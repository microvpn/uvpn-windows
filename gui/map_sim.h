// SPDX-License-Identifier: MPL-2.0
// What the map (map.h) shows, and how it moves: this PC as a star, each
// peer a planet held at a distance by a spring, kept apart from the others,
// slowly orbiting; its traffic as particles along the link, its DNS domains
// as moons, its routes as satellites or, past a few, a belt.  No windows
// here: the unit tests drive it.
//
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "model.h"

namespace map {

struct Vec {
	float x = 0, y = 0;
};

struct Body {
	uint32_t id = 0;
	std::string name, label; // the status's name, and what the map says
	model::Peer peer;        // as the last status had it
	bool redirect = false;   // carries all traffic
	bool all_names = false;  // its DNS answers every name
	bool gone = false;       // not in the status any more: fades out, then goes
	Vec p, v;
	float alpha = 0; // 0..1
	float r = 15;    // radius: grows with traffic
	float phase = 0; // where its moons start
	uint32_t colour = 0; // 0xRRGGBB
	double rx = 0, tx = 0; // bytes/s, eased
	float acc_rx = 0, acc_tx = 0;
};

struct Particle {
	uint32_t body;
	int side;        // +1: in (rx), toward this PC; -1: out (tx)
	float t, speed;  // 0..1 along the link
	float jitter, size;
};

// Where the rings around a body are, out from its centre
struct Orbits {
	float moons;  // the first moon's (or the "all names" halo's)
	float routes; // the satellites' or the belt's
};

class Sim {
public:
	static constexpr size_t FEW_ROUTES = 4; // more: a belt
	static constexpr size_t MAX_PARTICLES = 600;

	// A new status: bodies for new peers, far out; the gone fade.  While
	// not connected, every peer goes.
	void update(const model::Model &m);
	// @dt seconds on; @drift: the slow orbit and wander
	void step(float dt, bool drift);

	// The mouse: what is at @w (world coordinates)
	enum class What { none, client, body, belt };
	struct Hit {
		What what = What::none;
		uint32_t id = 0;
	};
	Hit pick(Vec w) const;
	// a body (or, id 0, this PC) held at @w; let go with velocity @v
	void hold(uint32_t id, Vec w);
	void release(uint32_t id, Vec v);

	const Body *body(uint32_t id) const;
	Orbits orbits(const Body &b) const;
	// a point on body @b's link, @t from this PC (0) to it (1): two lanes,
	// in on one side, out on the other; @mid gets the curve's control point
	Vec lane(const Body &b, int side, float t, float jitter, Vec *mid = nullptr) const;

	std::vector<Body> bodies;
	std::vector<Particle> particles;
	Vec client, client_v;
	bool connected = false, dns_block = false;
	std::string profile;
	double t = 0;     // seconds since it began (double: a map open for days)
	double wander = 0; // seconds of drift
	Vec drift;       // the whole map's slow wander

private:
	static constexpr uint32_t NONE = 0xffffffff;
	float rnd(); // 0..1, the same each run
	uint32_t seed_ = 12345, next_id_ = 1, held_ = NONE;
};

} // namespace map
