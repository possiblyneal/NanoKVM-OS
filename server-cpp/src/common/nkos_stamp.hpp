#pragma once

// Boot-lab instrumentation, never upstream. stamp() writes "nkos: <text>" to /dev/kmsg at KERN_EMERG, the
// one level the console prints under loglevel=0, so the line reaches the UART when the call runs and the lab
// times it on the UART host's clock. watch_tx() reports when the network driver hands over the packet that
// completes a message on a TCP socket (software TX timestamp, CLOCK_REALTIME), with the time of the report, so
// the lab subtracts the report delay from the report line's UART time.

#include <fcntl.h>
#include <time.h>
#include <linux/errqueue.h>
#include <linux/net_tstamp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

namespace nkos::stamp {

inline int kmsg()
{
	static int fd = [] {
		// The default ratelimit drops user writes after 10 lines per 5 s.
		if (int p = ::open("/proc/sys/kernel/printk_devkmsg", O_WRONLY); p >= 0) {
			(void)!::write(p, "on\n", 3);
			::close(p);
		}
		return ::open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
	}();
	return fd;
}

inline void mark(const std::string &text)
{
	std::string line = "<0>nkos: " + text + "\n";
	if (int fd = kmsg(); fd >= 0) (void)!::write(fd, line.data(), line.size());
}

// Marks name the first time only; each call site passes its own flag.
inline void first(std::atomic_flag &once, const char *name)
{
	if (!once.test_and_set()) mark(name);
}

inline std::int64_t realtime_ns()
{
	timespec t{};
	clock_gettime(CLOCK_REALTIME, &t);
	return std::int64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
}

// Byte offset one past everything handed to the kernel on the socket.
inline std::uint64_t tcp_end(int fd)
{
	tcp_info info{};
	socklen_t size = sizeof info;
	if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size) != 0) return 0;
	return info.tcpi_bytes_sent + info.tcpi_notsent_bytes;
}

// Turns on software TX timestamps keyed by TCP byte offset; returns the offset they count from, 0 on failure.
inline std::uint64_t enable_tx(int fd)
{
	std::uint64_t base = tcp_end(fd);
	int flags = SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_OPT_ID |
	            SOF_TIMESTAMPING_OPT_ID_TCP | SOF_TIMESTAMPING_OPT_TSONLY;
	if (base == 0 || setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING, &flags, sizeof flags) != 0) return 0;
	return base;
}

// Waits up to 200 ms for the TX timestamp of the send whose last byte ends at `end`, on a dup of the socket.
inline void watch_tx(int socket, std::uint64_t base, std::uint64_t end, std::size_t message)
{
	int fd = ::dup(socket);
	if (fd < 0) return;
	std::thread([fd, base, end, message] {
		auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
		bool found = false;
		while (!found && std::chrono::steady_clock::now() < deadline) {
			char control[512];
			msghdr msg{};
			msg.msg_control = control;
			msg.msg_controllen = sizeof control;
			if (recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) {
				std::this_thread::sleep_for(std::chrono::microseconds(200));
				continue;
			}
			std::int64_t sw = 0;
			std::uint32_t id = 0;
			bool have_id = false;
			for (cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
				if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SO_TIMESTAMPING) {
					scm_timestamping ts;
					std::memcpy(&ts, CMSG_DATA(c), sizeof ts);
					sw = std::int64_t(ts.ts[0].tv_sec) * 1000000000 + ts.ts[0].tv_nsec;
				} else if ((c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR) ||
				           (c->cmsg_level == SOL_IPV6 && c->cmsg_type == IPV6_RECVERR)) {
					sock_extended_err err;
					std::memcpy(&err, CMSG_DATA(c), sizeof err);
					if (err.ee_origin == SO_EE_ORIGIN_TIMESTAMPING && err.ee_info == SCM_TSTAMP_SND) {
						id = err.ee_data;
						have_id = true;
					}
				}
			}
			if (!have_id || sw == 0 || base + id + 1 != end) continue;
			found = true;
			char line[160];
			std::snprintf(line, sizeof line, "tx end=%llu bytes=%zu sw=%lld now=%lld", (unsigned long long)end,
			              message, (long long)sw, (long long)realtime_ns());
			mark(line);
		}
		if (!found) mark("tx missing end=" + std::to_string(end));
		int off = 0;
		setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING, &off, sizeof off);
		::close(fd);
	}).detach();
}

// H60: start-up step laps kept in memory on CLOCK_MONOTONIC, written to the kernel log 5 s after report_laps()
// (well past the first frame), so console output does not stall the steps they time.
struct Lap {
	const char *name;
	std::int64_t ns, thread_ns, process_ns;
	long thread_majflt, process_majflt;
};
inline Lap laps[64];
inline std::atomic<int> lap_count{0};

inline void lap(const char *name)
{
	auto ns = [](clockid_t c) {
		timespec t{};
		clock_gettime(c, &t);
		return std::int64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
	};
	rusage thread{}, process{};
	getrusage(RUSAGE_THREAD, &thread);
	getrusage(RUSAGE_SELF, &process);
	int i = lap_count.fetch_add(1);
	if (i < 64)
		laps[i] = {name, ns(CLOCK_MONOTONIC), ns(CLOCK_THREAD_CPUTIME_ID), ns(CLOCK_PROCESS_CPUTIME_ID),
		           thread.ru_majflt, process.ru_majflt};
}

inline void report_laps()
{
	std::thread([] {
		std::this_thread::sleep_for(std::chrono::seconds(5));
		int n = lap_count.load() < 64 ? lap_count.load() : 64;
		char line[160];
		for (int i = 0; i < n; ++i) {
			std::snprintf(line, sizeof line, "lap %s %lld %lld %lld %ld %ld", laps[i].name, (long long)laps[i].ns,
			              (long long)laps[i].thread_ns, (long long)laps[i].process_ns, laps[i].thread_majflt,
			              laps[i].process_majflt);
			mark(line);
		}
	}).detach();
}

}  // namespace nkos::stamp
