// Orthographic solid model. Dimensions are in millimetres, with +Z towards
// the clear lid. Shared camera poses can be rasterized once for a whole aisle.
const TAU = Math.PI * 2;
const outline = (x, y, w, h, c = 1) => [
  [x + c, y],
  [x + w - c, y],
  [x + w, y + c],
  [x + w, y + h - c],
  [x + w - c, y + h],
  [x + c, y + h],
  [x, y + h - c],
  [x, y + c],
];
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
const shellOutline = outline(0, 0, 100, 63, 2.4);
const aperture = [
  [11, 20],
  [15, 15],
  [48, 15],
  [55, 10.5],
  [80, 10.5],
  [89, 17],
  [89, 37],
  [83, 44],
  [18, 45],
  [11, 40],
];
const lidOutline = outline(8.5, 9, 83, 38, 4);
const spindles = [
  [35, 31, 14.2, 6.2],
  [70, 25, 10.2, 5.2],
];
const mounting = [
  [4.7, 5.1],
  [94.9, 5.1],
  [5, 57.9],
  [94.9, 57.9],
];
const splitWell = [
  [16, 38],
  [15.5, 31],
  [23, 21],
  [34, 16.6],
  [63, 15],
  [73, 15],
  [80, 19],
  [83, 28],
  [82, 37.8],
  [78.8, 40],
  [20, 41.5],
];

export function renderCassette(yaw, elevation, article, selected = false) {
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
  const grad = (x, y, x2, y2, stops) => {
    const gradient = g.createLinearGradient(x, y, x2, y2);
    stops.forEach(([at, color]) => gradient.addColorStop(at, color));
    return gradient;
  };
  // Rear glazing stays transparent through both the open space between the reels
  // and the spindle bores. Only the load-bearing perimeter is opaque.
  solid(
    shellOutline,
    [],
    -5.1,
    -4.6,
    "rgba(182,208,204,.19)",
    [179, 202, 196],
    0.52,
  );
  solid(
    outline(0.7, 0.8, 98.6, 61.4, 2.1),
    [aperture],
    -4.5,
    -2.7,
    "#a6a69b",
    [177, 178, 161],
  );
  const frontFrame = outline(1.0, 1.2, 98, 60.4, 2);
  const guides = mounting.map(([x, y]) => circle(x, y, 1.65, 20));
  solid(
    frontFrame,
    [aperture, ...guides],
    -2.7,
    1.1,
    "#e2dfd1",
    [190, 188, 172],
  );
  // A distinct dark gasket at the split line makes the case thickness legible.
  const seam = outline(0.4, 0.5, 99.2, 62.1, 2.1);
  walls(seam, -1.7, -1.25, [98, 109, 99]);
  // Perforated shells, moulded grip ribs and the recessed transport openings.
  const head = [
    [19.3, 61],
    [21.8, 52.1],
    [78.5, 52.1],
    [81.2, 61],
  ];
  const ports = [30, 46.6, 63.3].map((x) => outline(x, 55.7, 7.4, 3.7, 0.5));
  solid(head, ports, 1.15, 4.8, "#d2cfc0", [166, 164, 150]);
  for (const p of ports) flat([p], 1.2, "#494d45");
  // Re-draw the aperture walls above the dark socket floors.
  ports.forEach((h) => walls(h, 1.2, 4.8, [151, 151, 134], true));
  for (const x of [4.8, 91.3])
    for (let j = 0; j < 5; j++) {
      const rib = outline(x, 20 + j * 3.3, 3.4, 1.12, 0.32);
      solid(rib, [], 1.1, 2.25, "#f0eee3", [164, 165, 148]);
    }
  // Tape follows a closed circuit, with separate guide rollers at the bends.
  line([...splitWell, splitWell[0]], -1.6, "#594939", 0.78);
  line([...splitWell, splitWell[0]], -0.9, "#b98961", 0.31);
  for (const [x, y] of [
    [17, 38],
    [81, 37.7],
  ]) {
    solid(
      circle(x, y, 1.7, 16),
      [circle(x, y, 0.57, 12)],
      -2.1,
      0.15,
      "#d4cdb9",
      [149, 146, 128],
    );
  }
  for (const [x, y, r, hub] of spindles) {
    const bore = circle(x, y, hub * 0.46, 28),
      pack = circle(x, y, r),
      core = circle(x, y, hub);
    solid(pack, [bore], -2.2, -0.15, "#977259", [112, 85, 67]);
    for (let q = hub + 1; q < r - 0.2; q += 0.72)
      line(
        [...circle(x, y, q), [x + q, y]],
        -0.12,
        "rgba(234,196,156,.65)",
        0.14,
      );
    solid(
      circle(x, y, r + 0.6),
      [circle(x, y, r - 1)],
      -0.14,
      0.8,
      "rgba(237,225,200,.75)",
      [192, 177, 153],
      0.8,
    );
    const petals = Array.from({ length: 6 }, (_, i) => {
      const angle = (i * TAU) / 6 + 0.22;
      return circle(
        x + Math.cos(angle) * hub * 0.73,
        y + Math.sin(angle) * hub * 0.73,
        hub * 0.155,
        12,
      );
    });
    solid(core, [bore, ...petals], -0.12, 2.1, "#f0e9d8", [178, 164, 139]);
    solid(
      circle(x, y, hub * 0.57, 32),
      [bore],
      2.1,
      2.65,
      "#c7ab85",
      [170, 144, 111],
    );
  }
  // The raised front bezel stands above the reel bed. Its cut-out has
  // actual rear and front rims, so its inner walls change width with the view.
  solid(lidOutline, [aperture], 1.1, 3.25, "#d8d9cd", [164, 169, 156]);
  line([...lidOutline, lidOutline[0]], 3.27, "#faf9ed", 0.26);
  for (const [x, y] of mounting) {
    const socket = circle(x, y, 1.65, 18),
      head = circle(x, y, 1.12, 18);
    flat([socket], -1.1, "#707469");
    walls(socket, -1.1, 1.1, [140, 142, 129], true);
    solid(head, [], -0.8, 0.55, "#bec1b1", [154, 160, 143]);
    line(
      [
        [x - 0.66, y - 0.22],
        [x + 0.68, y + 0.22],
      ],
      0.57,
      "#4c5148",
      0.25,
    );
  }
  // Moulded bosses rise off the rim and also support the clear cover.
  for (const [x, y] of [
    [11.6, 12.7],
    [87.9, 13.7],
    [12.6, 43],
    [87.7, 42.7],
  ]) {
    const outer = circle(x, y, 1.12, 14);
    solid(
      outer,
      [circle(x, y, 0.36, 12)],
      3.25,
      4.85,
      "#d6d7c9",
      [153, 162, 145],
    );
  }
  const glass = outline(9.35, 10.05, 81.2, 36, 3.0);
  plane(5.05);
  const gloss = grad(4, 4, 87, 50, [
    [0, "rgba(249,255,253,.38)"],
    [0.24, "rgba(231,249,247,.09)"],
    [0.55, "rgba(181,216,215,.085)"],
    [1, "rgba(252,255,250,.23)"],
  ]);
  solid(glass, [], 4.75, 5.05, gloss, [165, 197, 193], 0.62);
  line([...glass, glass[0]], 5.07, "rgba(255,255,249,.80)", 0.31);
  plane(5.08);
  g.save();
  g.clip(path([glass]));
  const streak = 8 + Math.sin(yaw) * 21;
  g.fillStyle = "rgba(255,255,255,.17)";
  g.fill(
    path([
      [
        [streak, 9],
        [streak + 5, 9],
        [streak - 9, 47],
        [streak - 14, 47],
      ],
    ]),
  );
  g.restore();
  // Raised spine grips extend beyond the body silhouette.
  for (const x of [9, 14, 19, 74, 79, 84]) {
    const cap = outline(x, -0.95, 3.35, 1.45, 0.35);
    solid(cap, [], -3.3, 2.3, "#e5e6d8", [169, 174, 156]);
  }
  const tab = outline(52, -1.55, 12.8, 2.8, 0.6);
  solid(tab, [], -3.0, 2.9, selected ? "#a8c94f" : "#cecfc1", [160, 169, 146]);
  plane(1.22);
  g.fillStyle = "#3f4840";
  g.font = "bold 2.8px monospace";
  g.fillText("AOM  /  ARCHIVES", 10, 5.9);
  g.font = "2.05px monospace";
  g.fillText(article ? article.date : "REFERENCE MEDIA", 10, 8.7);
  g.font = "bold 3.0px monospace";
  g.fillText(article ? article.number : "TYPE I", 74, 7.1);
  if (article) {
    g.font = "bold 2.8px sans-serif";
    g.fillText(article.title, 8.3, 51.4, 60);
  }
  for (let i = 0; i < 23; i++)
    g.fillRect(78 + i * 0.49, 48, ((i % 3) + 1) * 0.1, 3);
  // Frost the storage copies while preserving the clear apertures. A quiet
  // background keeps the shelf readable when hundreds of spines share the view.
  if (!detailed) {
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.globalCompositeOperation = "source-atop";
    g.fillStyle = "rgba(240, 235, 222, .62)";
    g.fillRect(0, 0, image.width, image.height);
  }
  return {
    image,
    left,
    top,
    width: image.width / scale,
    height: image.height / scale,
  };
}
