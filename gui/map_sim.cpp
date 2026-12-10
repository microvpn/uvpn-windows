// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 OpenVPN Inc.
// Author: Lev Stipakov <lev@lestisoftware.fi>

#include "map_sim.h"

#include <algorithm>
#include <cmath>

#include "format.h"

namespace map {

namespace {

constexpr float PI = 3.14159265f;
// the planets' colours: told apart by lightness too, not hue alone
constexpr uint32_t HUES[] = {0x6f8cff, 0x2fd0b5, 0xff7aa8, 0xb48cff, 0xffd166, 0x5ec8ff};

uint32_t hue_of(const std::string &name)
{
	uint32_t h = 2166136261u; // FNV-1a: a peer keeps its colour
	for (unsigned char c : name)
		h = (h ^ c) * 16777619u;
	return HUES[h % (sizeof(HUES) / sizeof(HUES[0]))];
}

// how far from this PC a body rests
float rest(const Body &b)
{
	if (b.gone)
		return 600;
	if (b.redirect)
		return 185;
	const std::string &s = b.peer.state;
	return s == "up" ? 245.0f : s == "connecting" ? 340.0f : 400.0f;
}

float ease(float dt, float rate)
{
	return std::min(1.0f, dt * rate);
}

} // namespace

float Sim::rnd()
{
	seed_ = seed_ * 1664525u + 1013904223u;
	return (seed_ >> 8) / 16777216.0f;
}

void Sim::update(const model::Model &m)
{
	connected = m.service_up && m.state != "disconnected";
	dns_block = m.dns_block;
	profile = m.active;
	for (auto &b : bodies)
		b.gone = true;
	if (!connected)
		return;
	for (auto &p : m.peers) {
		Body *b = nullptr;
		for (auto &x : bodies)
			if (x.name == p.name)
				b = &x;
		if (!b) {
			Body n;
			n.id = next_id_++;
			n.name = p.name;
			n.colour = hue_of(p.name);
			n.phase = rnd() * 2 * PI;
			// in from far out, each at its own angle
			float a = bodies.size() * 2.39996f + rnd() * 0.5f;
			n.p = {client.x + cosf(a) * 520, client.y + sinf(a) * 520};
			bodies.push_back(n);
			b = &bodies.back();
		}
		b->gone = false;
		b->peer = p;
		b->label = format::name(p, m.active);
		b->redirect = p.redirect;
		b->all_names = p.state == "up" && !p.dns.empty() && p.domains.empty();
	}
}

const Body *Sim::body(uint32_t id) const
{
	for (auto &b : bodies)
		if (b.id == id)
			return &b;
	return nullptr;
}

Orbits Sim::orbits(const Body &b) const
{
	Orbits o;
	o.moons = b.r + 22;
	float next = o.moons;
	if (b.peer.state == "up")
		next += b.all_names ? 14 : b.peer.domains.size() * 13.0f;
	o.routes = next + 16;
	return o;
}

Vec Sim::lane(const Body &b, int side, float t, float jitter, Vec *mid) const
{
	float dx = b.p.x - client.x, dy = b.p.y - client.y;
	float len = std::max(1.0f, sqrtf(dx * dx + dy * dy));
	float nx = -dy / len, ny = dx / len, off = side * len * 0.1f + jitter;
	Vec m = {(client.x + b.p.x) / 2 + nx * off, (client.y + b.p.y) / 2 + ny * off};
	if (mid)
		*mid = m;
	float u = 1 - t;
	return {u * u * client.x + 2 * u * t * m.x + t * t * b.p.x,
		u * u * client.y + 2 * u * t * m.y + t * t * b.p.y};
}

void Sim::step(float dt, bool drift_on)
{
	t += dt;
	if (drift_on)
		wander += dt;
	drift = {(float)(sin(wander * 0.07) * 40 + sin(wander * 0.023) * 25),
		 (float)(cos(wander * 0.053) * 28)};

	// this PC: back to the middle
	if (held_ != 0) {
		float k = expf(-3 * dt);
		client_v.x = (client_v.x - client.x * 5 * dt) * k;
		client_v.y = (client_v.y - client.y * 5 * dt) * k;
		client.x += client_v.x * dt;
		client.y += client_v.y * dt;
	}

	// the particles: each peer with traffic its share, so a busy one
	// leaves some for the others
	size_t busy = 0;
	for (auto &b : bodies)
		busy += b.peer.state == "up" && !b.gone && (b.rx >= 500 || b.tx >= 500);
	size_t share = MAX_PARTICLES / std::max<size_t>(1, busy);

	for (auto &b : bodies) {
		size_t mine = 0;
		for (auto &q : particles)
			mine += q.body == b.id;
		float dx = b.p.x - client.x, dy = b.p.y - client.y;
		float d = std::max(1.0f, sqrtf(dx * dx + dy * dy)), ux = dx / d, uy = dy / d;
		float spring = -2.2f * (d - rest(b));
		float fx = spring * ux, fy = spring * uy;
		// a slow orbit; one connecting spirals in
		float orbit = b.peer.state == "connecting" && !b.gone ? 70.0f : drift_on ? 9.0f : 0.0f;
		fx += -uy * orbit;
		fy += ux * orbit;
		for (auto &o : bodies) {
			if (&o == &b || o.alpha < 0.05f)
				continue;
			float ex = b.p.x - o.p.x, ey = b.p.y - o.p.y;
			float e2 = std::max(900.0f, ex * ex + ey * ey), e = sqrtf(e2);
			float f = 2.4e6f / e2;
			fx += f * ex / e;
			fy += f * ey / e;
		}
		if (held_ != b.id) {
			float k = expf(-1.7f * dt);
			b.v.x = (b.v.x + fx * dt) * k;
			b.v.y = (b.v.y + fy * dt) * k;
			b.p.x += b.v.x * dt;
			b.p.y += b.v.y * dt;
		}
		float want = b.gone ? 0.0f : b.peer.state == "up" || b.peer.state == "connecting" ? 1.0f : 0.5f;
		b.alpha += (want - b.alpha) * ease(dt, want > b.alpha ? 2.0f : 0.7f);

		// traffic: eased toward the model's rates; the planet grows with it
		bool up = b.peer.state == "up" && !b.gone;
		double rx = up ? b.peer.rate.rx : 0, tx = up ? b.peer.rate.tx : 0;
		b.rx += (rx - b.rx) * ease(dt, 3);
		b.tx += (tx - b.tx) * ease(dt, 3);
		float r = 15 + 3.2f * log10f(1 + (float)(b.rx + b.tx) / 5e4f);
		b.r += (r - b.r) * ease(dt, 2);
		auto spawn = [&](double rate, float &acc, int side) {
			if (!up || rate < 500)
				return;
			acc += std::min(45.0f, 2 + 9 * log10f(1 + (float)rate / 4e4f)) * dt;
			for (; acc >= 1; acc -= 1)
				if (particles.size() < MAX_PARTICLES && mine++ < share)
					particles.push_back({b.id, side, 0, 0.35f + rnd() * 0.3f,
							     (rnd() - 0.5f) * 14, 0.6f + rnd() * 0.7f});
		};
		spawn(b.rx, b.acc_rx, 1);
		spawn(b.tx, b.acc_tx, -1);
	}

	for (auto &q : particles)
		q.t += q.speed * dt;
	particles.erase(std::remove_if(particles.begin(), particles.end(),
				       [&](const Particle &q) {
					       const Body *b = body(q.body);
					       return q.t >= 1 || !b || b->gone || b->peer.state != "up";
				       }),
			particles.end());
	bodies.erase(std::remove_if(bodies.begin(), bodies.end(),
				    [](const Body &b) { return b.gone && b.alpha < 0.01f; }),
		     bodies.end());
}

Sim::Hit Sim::pick(Vec w) const
{
	auto dist = [](Vec a, Vec b) { return hypotf(a.x - b.x, a.y - b.y); };
	if (dist(w, client) < 26)
		return {What::client, 0};
	for (auto &b : bodies)
		if (b.alpha >= 0.3f && dist(w, b.p) < b.r + 9)
			return {What::body, b.id};
	// a belt: an ellipse, tilted as map.cpp draws it
	for (auto &b : bodies) {
		if (b.alpha < 0.3f || b.peer.state != "up" || b.peer.routes.size() <= FEW_ROUTES)
			continue;
		float R = orbits(b).routes, a = -0.45f, dx = w.x - b.p.x, dy = w.y - b.p.y;
		float rx = dx * cosf(a) - dy * sinf(a), ry = (dx * sinf(a) + dy * cosf(a)) / 0.38f;
		float d = hypotf(rx, ry);
		if (d > R - 8 && d < R + 16)
			return {What::belt, b.id};
	}
	return {};
}

void Sim::hold(uint32_t id, Vec w)
{
	held_ = id;
	if (id == 0) {
		client = w;
		client_v = {};
		return;
	}
	for (auto &b : bodies)
		if (b.id == id) {
			b.p = w;
			b.v = {};
		}
}

void Sim::release(uint32_t id, Vec v)
{
	held_ = NONE;
	v.x = std::max(-900.0f, std::min(900.0f, v.x));
	v.y = std::max(-900.0f, std::min(900.0f, v.y));
	if (id == 0)
		client_v = v;
	for (auto &b : bodies)
		if (b.id == id)
			b.v = v;
}

} // namespace map
