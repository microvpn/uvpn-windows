// SPDX-License-Identifier: MPL-2.0
// How the window's changes move: see motion.h.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "motion.h"

#include <set>

namespace motion {

double ease(double t)
{
	if (t <= 0)
		return 0;
	if (t >= 1)
		return 1;
	double u = 1 - t;
	return 1 - u * u * u;
}

double progress(uint64_t start, uint64_t ms, uint64_t now)
{
	if (!ms || now >= start + ms)
		return 1;
	return ease(now <= start ? 0 : (double)(now - start) / ms);
}

void Tween::set(double target, uint64_t now, bool animate)
{
	if (set_ && target == to_)
		return;
	from_ = set_ && animate ? value(now) : target;
	to_ = target;
	start_ = now;
	set_ = true;
}

double Tween::value(uint64_t now) const
{
	return from_ + (to_ - from_) * progress(start_, MS, now);
}

bool Order::apply(const std::vector<std::string> &wanted, uint64_t now)
{
	waiting_ = false;
	if (wanted == shown_)
		return false;
	// rows that come or go: at once
	if (!any_ || std::set<std::string>(wanted.begin(), wanted.end()) !=
			     std::set<std::string>(shown_.begin(), shown_.end())) {
		shown_ = wanted;
		moved_ = now;
		any_ = true;
		return false;
	}
	if (now < moved_ + EVERY) {
		waiting_ = true;
		return false;
	}
	shown_ = wanted;
	moved_ = now;
	return true;
}

void Settle::set(double v, uint64_t now)
{
	if (set_ && v == v_)
		return;
	v_ = v;
	since_ = now;
	set_ = true;
}

bool Settle::settled(uint64_t now, double *out) const
{
	if (!set_ || now < since_ + HOLD)
		return false;
	*out = v_;
	return true;
}

} // namespace motion
