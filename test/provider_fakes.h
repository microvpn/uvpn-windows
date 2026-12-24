// SPDX-License-Identifier: MPL-2.0
// uvpn-service tests: what the provider uses, faked (provider_fakes.cpp),
// and how a test steers it.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <windows.h>

#include <atomic>
#include <string>

// Whose session the provider runs in: @session of user @sid, "" for none
void fake_seat(DWORD session, const std::string &sid);

// How the next program started behaves: "", "stays" or "deaf"
// (provider_child.c)
void fake_program(const std::string &how);
extern std::atomic<bool> fake_registered; // a provider is set up
extern std::atomic<DWORD> fake_launch_ms; // how long its start takes
extern std::atomic<bool> fake_launching;  // one is under way

// The programs started so far, and the @i-th: what it was sent, a line a
// message; a line of orders for it; whether it still runs
int started();
std::string heard(int i);
void order(int i, const std::string &line);
bool runs(int i);
std::string user_of(int i);

// The tunnel.  What was asked of it, in order: "connect PROFILE",
// "disconnect"
std::string asked();
std::string tunnel_state(); // "down", "up", "stopping"
extern std::atomic<DWORD> fake_connect_ms; // how long a start takes
extern std::atomic<bool> fake_connecting;  // one is under way
extern std::atomic<bool> fake_slow_stop;   // a stop waits for tunnel_stopped()
void tunnel_stopped();
void tunnel_died(const std::string &why); // by itself
void tunnel_of(const std::string &sid);   // up, connected by hand

// The log of the provider's lines
std::string provider_log();

// The disk read (disk.h): how long it takes, and how many there were
extern std::atomic<DWORD> fake_disk_ms;
extern std::atomic<int> fake_disk_reads;
