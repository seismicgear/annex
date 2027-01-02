// A hero-only, object-space relief atlas. Bake once; no texture synthesis in the
// animation loop. Power-of-two dimensions keep WebGL1 mipmaps valid as well.
export function heroSurfaceSize(maxTextureSize = 4096) {
  const edge = Math.min(4096, Math.max(256, maxTextureSize));
  const height = 2 ** Math.floor(Math.log2(edge));
  return { width: height / 2, height };
}

export function createHeroSurface(doc, maxTextureSize = 4096, monochrome = false) {
  const { width, height } = heroSurfaceSize(maxTextureSize);
  const canvas = doc.createElement('canvas');
  canvas.width = width; canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;
  let seed = 918273;
  const random = () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed / 4294967296; };
  // R is shallow relief, G is local roughness and B is mineral density. Correlated
  // flowing strata replace independent painted facets; their roughness, height
  // and absorption now describe the same material. Evaluate their broad shape
  // at its useful frequency, then bake genuinely fine grain at the final size.
  const base = doc.createElement('canvas');
  base.width = Math.min(512, width); base.height = base.width * 2;
  const bc = base.getContext('2d', { willReadFrequently: true });
  if (!bc) return null;
  const layers = [4, 16, 64].map(columns => ({ columns, rows: columns * 2,
    values: Float32Array.from({ length: columns * columns * 2 }, random) }));
  const sample = (layer, u, v) => {
    const gx = u * layer.columns, gy = v * layer.rows;
    const ix = Math.floor(gx), iy = Math.floor(gy), fx = gx - ix, fy = gy - iy;
    const sx = fx * fx * (3 - 2 * fx), sy = fy * fy * (3 - 2 * fy);
    const at = (x, y) => layer.values[((y % layer.rows + layer.rows) % layer.rows) * layer.columns + (x % layer.columns + layer.columns) % layer.columns];
    return (at(ix, iy) * (1 - sx) + at(ix + 1, iy) * sx) * (1 - sy)
      + (at(ix, iy + 1) * (1 - sx) + at(ix + 1, iy + 1) * sx) * sy;
  };
  const smooth = (a, b, value) => { const t = Math.max(0, Math.min(1, (value - a) / (b - a))); return t * t * (3 - 2 * t); };
  const data = bc.createImageData(base.width, base.height), pixels = data.data;
  for (let y = 0; y < base.height; y++) for (let x = 0; x < base.width; x++) {
    const u = x / base.width, v = y / base.height;
    const broad = sample(layers[0], u, v), middle = sample(layers[1], u + broad * .07, v);
    const fine = sample(layers[2], u, v + middle * .012);
    const flow = Math.sin((u * 2 + v * 3 + broad * .6 + middle * .08) * Math.PI * 2);
    const seam = smooth(.91, .998, flow) * smooth(.28, .6, middle);
    const density = broad * .34 + middle * .42 + fine * .24;
    const offset = (y * base.width + x) * 4;
    pixels[offset] = 24 + broad * 100 + middle * 72 + fine * 35 - seam * 10;
    pixels[offset + 1] = 45 + density * 112 + seam * 24;
    pixels[offset + 2] = 40 + density * 132 - seam * 24;
    pixels[offset + 3] = 255;
  }
  bc.putImageData(data, 0, 0);
  ctx.imageSmoothingEnabled = true; ctx.imageSmoothingQuality = 'low';
  ctx.drawImage(base, 0, 0, width, height);
  const image = ctx.getImageData(0, 0, width, height), finePixels = image.data;
  for (let at = 0; at < finePixels.length; at += 4) {
    const grain = random() - .5, pore = grain > .498 ? -5 : 0;
    finePixels[at] += pore * .2;
    finePixels[at + 1] += grain * 10 - pore * 2;
    finePixels[at + 2] += grain * 7 + pore;
    if (monochrome) {
      const value = 106 + finePixels[at + 2] * .2 + (finePixels[at] - 128) * .2;
      finePixels[at] = finePixels[at + 1] = finePixels[at + 2] = value;
    }
  }
  ctx.putImageData(image, 0, 0);
  return canvas;
}
