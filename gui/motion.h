// SPDX-License-Identifier: MPL-2.0
// How the window's changes move, timed by a clock given to each call (ms,
// monotonic): numbers that roll to a new value, rows that change places in
// groups and slide, a height that settles before the window follows.
// No windows here: the unit tests drive it with a made-up clock.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace motion {

// 0..1 over 0..1, fast then slow (cubic ease-out); outside: clamped
double ease(double t);

// How far along a move that started at @start and takes @ms is at @now:
// 0..1, eased
double progress(uint64_t start, uint64_t ms, uint64_t now);

// A number shown on its way to a new value, over MS.  Without animation it
// is there at once
class Tween {
public:
	static constexpr uint64_t MS = 400;

	// the value to go to, from where it is now
	void set(double target, uint64_t now, bool animate);
	double value(uint64_t now) const;
	bool moving(uint64_t now) const { return now < start_ + MS && from_ != to_; }
	double target() const { return to_; }

private:
	double from_ = 0, to_ = 0;
	uint64_t start_ = 0;
	bool set_ = false;
};

// The order of rows, changed at most every EVERY.  Rows that come or go
// change it at once; otherwise a new order waits for the next turn, so rows
// move in groups and never more than EVERY late.  (Waiting until the order
// holds still would keep a peer that came up at the bottom for as long as
// others kept coming up.)
class Order {
public:
	static constexpr uint64_t EVERY = 1500;

	// The order to show, given the one wanted at @now.  True if it moved
	// rows that were already there: they slide
	bool apply(const std::vector<std::string> &wanted, uint64_t now);
	const std::vector<std::string> &shown() const { return shown_; }
	// a new order is waiting for its turn
	bool waiting() const { return waiting_; }

private:
	std::vector<std::string> shown_;
	uint64_t moved_ = 0; // when the order last changed
	bool waiting_ = false, any_ = false;
};

// A value that has to hold still for HOLD before it counts: the height the
// window fits to, while what it shows is still changing
class Settle {
public:
	static constexpr uint64_t HOLD = 200;

	void set(double v, uint64_t now);
	// the value, once it has held still; @out unchanged before
	bool settled(uint64_t now, double *out) const;
	bool waiting(uint64_t now) const { return set_ && now < since_ + HOLD; }

private:
	double v_ = 0;
	uint64_t since_ = 0;
	bool set_ = false;
};

} // namespace motion
