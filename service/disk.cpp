// SPDX-License-Identifier: MPL-2.0
// uvpn-service: when the disks' encryption is read, and who is told
// (disk.h).
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "disk.h"

void Disk::ask(Done done)
{
	std::lock_guard<std::mutex> l(mu_);
	if (quit_)
		return;
	waiting_.push_back(std::move(done));
	if (!thread_.joinable())
		thread_ = std::thread(&Disk::run, this);
	cv_.notify_one();
}

void Disk::stop()
{
	{
		std::lock_guard<std::mutex> l(mu_);
		quit_ = true;
		waiting_.clear();
	}
	cv_.notify_one();
	if (thread_.joinable())
		thread_.join();
}

void Disk::run()
{
	std::unique_lock<std::mutex> l(mu_);
	for (;;) {
		cv_.wait(l, [&] { return quit_ || !waiting_.empty(); });
		if (quit_)
			return;
		std::vector<Done> w = std::move(waiting_);
		waiting_.clear();
		if (!have_ || GetTickCount64() - last_at_ >= cache_ms_) {
			l.unlock();
			DiskRead r = read_(timeout_ms_);
			l.lock();
			last_ = std::move(r);
			last_at_ = GetTickCount64();
			have_ = true;
			if (quit_)
				return;
		}
		DiskRead r = last_;
		l.unlock();
		for (auto &d : w)
			d(r);
		l.lock();
	}
}
