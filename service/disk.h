// SPDX-License-Identifier: MPL-2.0
// uvpn-service: each fixed volume's disk encryption (BitLocker), read for
// the provider (uvpn's docs/PROVIDER.md, op=disk-encryption), which runs
// as the user and cannot read it itself.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>
//
// The facts as WMI gives them (Win32_EncryptableVolume), never a verdict.
// One read at a time, from Disk's own thread, never under a caller's lock;
// an answer is kept CACHE_MS, so that a provider asking often does not
// make the service read often.  A read takes at most TIMEOUT_MS, then is
// ETIMEDOUT.

#pragma once

#include <windows.h>

#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

struct Volume {
	std::string name; // C:, or the volume's path when it has no letter
	bool system = false; // the volume Windows boots from
	unsigned protection = 0, conversion = 0; // ProtectionStatus, ConversionStatus
	std::string error; // not read: a code (locked, unreadable); "" if read
};

struct DiskRead {
	std::string err; // ENOTSUP (no BitLocker), ETIMEDOUT, EIO; "" if read
	std::vector<Volume> volumes;
};

// One Win32_EncryptableVolume as WMI gave it, UTF-8; what it left out unset
struct VolumeRow {
	std::string letter, device;
	std::optional<unsigned> type; // VolumeType: 0 the system's, 1 fixed, 2 removable
	std::optional<unsigned> protection, conversion;
	bool locked = false; // GetLockStatus said so
};

// @r as a volume; none for a removable one
std::optional<Volume> volume_of(const VolumeRow &r);

// The read itself, with WMI: at most @timeout_ms
DiskRead wmi_read(DWORD timeout_ms);

class Disk {
public:
	using Read = std::function<DiskRead(DWORD timeout_ms)>;
	using Done = std::function<void(const DiskRead &)>;

	static constexpr DWORD TIMEOUT_MS = 10000;
	static constexpr DWORD CACHE_MS = 10000;

	explicit Disk(Read read = wmi_read, DWORD cache_ms = CACHE_MS, DWORD timeout_ms = TIMEOUT_MS)
		: read_(std::move(read)), cache_ms_(cache_ms), timeout_ms_(timeout_ms)
	{
	}
	~Disk() { stop(); }

	// @done is called with the answer, from Disk's thread: the last one if
	// it is recent, else a new read's (one read for all who ask meanwhile)
	void ask(Done done);
	// No more answers; waits for a read under way
	void stop();

private:
	void run();

	Read read_;
	DWORD cache_ms_, timeout_ms_;
	std::mutex mu_;
	std::condition_variable cv_;
	std::vector<Done> waiting_;
	bool quit_ = false;
	bool have_ = false;
	DiskRead last_;
	ULONGLONG last_at_ = 0;
	std::thread thread_;
};
