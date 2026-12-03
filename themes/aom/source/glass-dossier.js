// Units are millimetres. Depth is positive towards the front pane.
const TAU = Math.PI * 2;
function circle(x, y, r, n = 40) {
  return Array.from({ length: n }, (_, i) => [
    x + r * Math.cos((i * TAU) / n),
    y + r * Math.sin((i * TAU) / n),
  ]);
}
function path(loops) {
  const shape = new Path2D();
  for (const ring of loops) {
    shape.moveTo(...ring[0]);
    for (const p of ring.slice(1)) shape.lineTo(...p);
    shape.closePath();
  }
  return shape;
}

// Two matching glass leaves with a raised filing tab; the space between them is open.
const leaf = [
  [0, 7],
  [1.4, 5.6],
  [5.8, 5.6],
  [8.8, 1.3],
  [10.5, 0.5],
  [36, 0.5],
  [39.8, 4.9],
  [41.3, 5.6],
  [98.7, 5.6],
  [100, 6.9],
  [100, 61.6],
  [98.6, 63],
  [1.4, 63],
  [0, 61.6],
];
const studs = [
  [5.1, 10.6],
  [94.9, 10.6],
  [5.1, 57.8],
  [94.9, 57.8],
];
const holes = studs.map(([x, y]) => circle(x, y, 0.96, 20));
let grainTile;
function grain(ctx) {
  if (!grainTile) {
    grainTile = document.createElement("canvas");
    grainTile.width = grainTile.height = 96;
    const tile = grainTile.getContext("2d");
    const pixels = tile.createImageData(96, 96);
    let state = 7109;
    for (let i = 0; i < pixels.data.length; i += 4) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      const value = state & 0x80000000 ? 255 : 76;
      pixels.data[i] = pixels.data[i + 1] = pixels.data[i + 2] = value;
      pixels.data[i + 3] = 8 + ((state >>> 12) & 23);
    }
    tile.putImageData(pixels, 0, 0);
  }
  const pattern = ctx.createPattern(grainTile, "repeat");
  pattern.setTransform(new DOMMatrix().scale(0.25));
  return pattern;
}
export function renderDossier(yaw, elevation, article, selected = false) {
  const detailed = Boolean(article);
  const scale = detailed ? 5.8 : 2.2,
    co = Math.cos(yaw),
    si = Math.sin(yaw),
    ce = Math.cos(elevation),
    se = Math.sin(elevation);
  const project = (x, y, z) => [
    (x - 50) * co + z * si,
    y * ce + (-(x - 50) * si + z * co) * se,
  ];
  const corners = [-1, 101].flatMap((x) =>
    [-3, 66].flatMap((y) => [-6, 8].map((z) => project(x, y, z))),
  );
  const left = Math.floor(Math.min(...corners.map((p) => p[0]))) - 1,
    top = Math.floor(Math.min(...corners.map((p) => p[1]))) - 1;
  const width = Math.ceil(Math.max(...corners.map((p) => p[0]))) - left + 1,
    height = Math.ceil(Math.max(...corners.map((p) => p[1]))) - top + 1;
  const image = document.createElement("canvas");
  image.width = Math.ceil(width * scale);
  image.height = Math.ceil(height * scale);
  const g = image.getContext("2d");
  function plane(z) {
    const [x, y] = project(0, 0, z);
    g.setTransform(
      scale * co,
      -scale * si * se,
      0,
      scale * ce,
      scale * (x - left),
      scale * (y - top),
    );
  }
  function flat(loops, z, color) {
    plane(z);
    g.fillStyle = color;
    g.fill(path(loops), "evenodd");
  }
  function line(points, z, color, weight = 0.22) {
    plane(z);
    g.beginPath();
    g.moveTo(...points[0]);
    for (const p of points.slice(1)) g.lineTo(...p);
    g.lineWidth = weight;
    g.strokeStyle = color;
    g.stroke();
  }
  function walls(loop, back, front, rgb, inward = false, alpha = 1) {
    g.setTransform(scale, 0, 0, scale, -left * scale, -top * scale);
    for (let i = 0; i < loop.length; i++) {
      const a = loop[i],
        b = loop[(i + 1) % loop.length],
        dx = b[0] - a[0],
        dy = b[1] - a[1];
      const normalSign = inward ? -1 : 1,
        len = Math.hypot(dx, dy),
        nx = (normalSign * dy) / len,
        ny = (-normalSign * dx) / len;
      if (-si * ce * nx - se * ny <= 0) continue;
      const light = 0.74 - 0.18 * nx - 0.2 * ny;
      g.fillStyle =
        "rgba(" +
        rgb.map((c) => Math.min(255, Math.round(c * light))).join(",") +
        "," +
        alpha +
        ")";
      g.fill(
        path([
          [
            project(...a, back),
            project(...b, back),
            project(...b, front),
            project(...a, front),
          ],
        ]),
      );
    }
  }
  function solid(edge, holes, back, front, color, sides, alpha = 1) {
    walls(edge, back, front, sides, false, alpha);
    holes.forEach((h) => walls(h, back, front, sides, true, alpha));
    flat([edge, ...holes], front, color);
  }

  function drawLeaf(back, front, isFront) {
    plane(front);
    const satin = g.createLinearGradient(0, 2, 93, 60);
    if (isFront) {
      satin.addColorStop(0, "rgba(249,253,247,.58)");
      satin.addColorStop(0.62, "rgba(213,227,218,.40)");
      satin.addColorStop(1, "rgba(232,240,232,.52)");
    } else {
      satin.addColorStop(0, "rgba(202,221,213,.50)");
      satin.addColorStop(1, "rgba(167,195,186,.39)");
    }
    solid(leaf, holes, back, front, satin, [164, 190, 179], 0.68);
    flat([leaf, ...holes], front, grain(g));
    line(
      [...leaf, leaf[0]],
      front,
      isFront ? "rgba(255,255,250,.95)" : "rgba(218,233,224,.88)",
      0.28,
    );
  }
  function cap(x, y, back, front, r) {
    plane(front);
    const metal = g.createLinearGradient(x - r, y - r, x + r, y + r);
    metal.addColorStop(0, "#7e8887");
    metal.addColorStop(0.25, "#e5eae9");
    metal.addColorStop(0.52, "#aab4b1");
    metal.addColorStop(0.73, "#f0f3ed");
    metal.addColorStop(1, "#909c9a");
    const rim = circle(x, y, r, 24);
    solid(rim, [], back, front, metal, [124, 138, 135]);
    line([...rim, rim[0]], front, "rgba(248,252,247,.86)", 0.13);
  }
  // Assembly order matters: the shank passes through both drilled leaves.
  for (const [x, y] of studs) cap(x, y, -5.9, -5.1, 1.85);
  drawLeaf(-5.1, -3.65, false);
  for (const [x, y] of studs) {
    solid(circle(x, y, 1.03, 20), [], -5.1, 4.95, "#a8b4b0", [159, 172, 168]);
  }
  drawLeaf(3.35, 4.8, true);
  // Frosted surface printing identifies the record without an opaque card insert.
  plane(4.82);
  const ink = article ? "#324b43" : "rgba(89,111,101,.48)";
  g.fillStyle = ink;
  g.font = "bold 2.7px monospace";
  g.fillText("AOM  /  ARCHIVES", 11, 16.1);
  g.font = "2.05px monospace";
  if (article) g.fillText(article.date, 69, 16.1);
  line(
    [
      [11, 19],
      [89, 19],
    ],
    4.82,
    article ? "#718b7e" : "#b9c9bd",
    0.24,
  );
  plane(4.82);
  g.fillStyle = ink;
  g.font = "bold 10.2px monospace";
  g.fillText(article ? article.number : "AOM", 10.5, 32);
  if (article) {
    const title = Array.from(article.title);
    g.font = "bold 4.1px sans-serif";
    // Split by measured width so Chinese and Latin titles keep their proportions.
    let row = "",
      y = 40;
    for (const c of title) {
      if (g.measureText(row + c).width > 76) {
        g.fillText(row, 11, y);
        row = "";
        y += 5.4;
      }
      if (y > 46) {
        break;
      }
      row += c;
    }
    if (row) g.fillText(row, 11, y, 76);
  }
  line(
    [
      [11, 50.5],
      [89, 50.5],
    ],
    4.82,
    "#89a195",
    0.19,
  );
  plane(4.82);
  g.fillStyle = ink;
  g.font = "1.85px monospace";
  g.fillText("DOCUMENT INDEX", 11, 55.2);
  for (let i = 0; i < 29; i++)
    g.fillRect(69 + i * 0.68, 52.5, 0.12 + ((i * 7) % 4) * 0.1, 2.6);
  if (selected) {
    g.fillStyle = "#8ea947";
    g.fillRect(12, 1.7, 20, 1.5);
  }
  for (const [x, y] of studs) {
    cap(x, y, 4.8, 5.05, 2.1);
    cap(x, y, 5.05, 5.84, 1.72);
    line(
      [
        [x - 0.54, y + 0.24],
        [x + 0.54, y - 0.24],
      ],
      5.86,
      "#798481",
      0.18,
    );
  }
  // The renderer uses this outline to scatter the scene behind the selected pane.
  const mask = leaf.map(([x, y]) => project(x, y, 4.8));
  return {
    image,
    left,
    top,
    width: image.width / scale,
    height: image.height / scale,
    mask,
  };
}
