// Object-space suspension. Music changes the force field, never the camera or
// canvas. A damped spring keeps each stone's position and velocity continuous
// through task, mode and audio changes. The renderer and vapour share this pose.
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
export function createMonolithMotion(items, height, width = height * 1.44) {
  const bodies = items.map(item => ({ item, x: 0, y: 0, z: 0, roll: 0, vx: 0, vy: 0, vz: 0, vr: 0 }));
  const byId = new Map(bodies.map(body => [body.item.index, body]));
  const neighbors=new Map(bodies.map(b=>[b,bodies.filter(o=>o!==b&&Math.abs(o.item.distance-b.item.distance)<=2.5&&Math.abs((o.item.x-b.item.x)*width)<(o.item.width+b.item.width)*2.1+300&&Math.abs((o.item.y-b.item.y)*height)<(o.item.height+b.item.height)*2+420)]));
  let elapsed = 0, charge = .06, bass = 0, air = 0;
  function step(seconds, { excitement = .06, audio = {} } = {}) {
    // Do not catch up an entire suspended tab in one frame.
    const duration = clamp(seconds, 0, .12), steps = Math.max(1, Math.ceil(duration / (1 / 90))), dt = duration / steps;
    for (let sub = 0; sub < steps; sub++) {
      elapsed += dt*(1+charge*1.1+bass*.8);
      charge += (clamp(excitement, 0, 1) - charge) * (1 - Math.exp(-dt * 1.5));
      bass += (clamp(audio.bass || 0, 0, 1) - bass) * (1 - Math.exp(-dt * 3.2));
      air += (clamp(audio.mid || 0, 0, 1) - air) * (1 - Math.exp(-dt * .85));
      for (const b of bodies) {
        const i = b.item, phase = i.phase + i.index * .73;
        const loose = i.kind === 'fragment' ? 1.35 : 1;
        const scale = Math.min(1.15, height / 850) * (.65 + i.depth * .35) * (i.suspension ?? 1);
        const energy = clamp(charge + bass * .48, 0, 1.35);
        // Asynchronous, predominantly vertical orbits with seconds of inertia.
        // Two incommensurate frequencies avoid a synchronous up/down wallpaper.
        const orbit = elapsed * (.38 + i.speed * .13) + phase;
        const lift = (20 + energy * 84) * loose * scale;
        const spread = (8 + energy * 38) * loose * scale;
        const targetY = (Math.sin(orbit) * .78 + Math.sin(orbit * .63 + phase) * .22) * lift;
        const targetX = Math.cos(orbit * .59 + phase * .4) * spread + i.side * energy * (12 + air * 14) * scale;
        const targetZ = Math.sin(orbit * .47 + phase) * (2 + energy * 12) * scale;
        const spring=3.2+energy*2;
        let fx = (targetX - b.x) * spring, fy = (targetY - b.y) * spring;
        // Chunks of one broken monolith breathe apart, then cohere. Nearby
        // bodies repel before their silhouettes intersect; no hard teleport.
        for (const other of neighbors.get(b)) {
          if (other === b || Math.abs(other.item.distance - i.distance) > 2.5) continue;
          const dx = (i.x - other.item.x) * width + b.x - other.x;
          const dy = (i.y - other.item.y) * height + b.y - other.y;
          const rx = (i.width + other.item.width) * .52 + 12;
          const ry = (i.height + other.item.height) * .48 + 16;
          const proximity = Math.hypot(dx / rx, dy / ry);
          if (proximity < 1.25 && proximity > .001) {
            const force = (1.25 - proximity) * (9 + energy * 24) * (i.suspension ?? 1);
            fx += dx / rx / proximity * force;
            fy += dy / ry / proximity * force;
          } else if (i.group === other.item.group && proximity < 4) {
            fx -= (b.x - other.x) * .035;
            fy -= (b.y - other.y) * .025;
          }
        }
        b.vx += (fx - b.vx * 3.2) * dt;
        b.vy += (fy - b.vy * 3.2) * dt;
        b.vz += ((targetZ - b.z) * 2.4 - b.vz * 2.8) * dt;
        const roll = Math.sin(orbit * .64) * (.015 + energy * .055) * loose;
        b.vr += ((roll - b.roll) * .8 - b.vr * 1.6) * dt;
        b.x += b.vx * dt; b.y += b.vy * dt; b.z += b.vz * dt; b.roll += b.vr * dt;
      }
    }
  }
  return { step, pose: index => byId.get(index), inspect: () => ({ elapsed, charge, bass, bodies: bodies.map(({ item, x, y, z, roll, vx, vy }) => ({ index: item.index, kind: item.kind, x, y, z, roll, vx, vy })) }) };
}
