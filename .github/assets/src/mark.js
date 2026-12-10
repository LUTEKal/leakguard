// Pixel mark: a drop (the leak, amber) that stops on a line (the guard, warm white).
const DROP = [
  '00000100000',
  '00001110000',
  '00001110000',
  '00011111000',
  '00111111100',
  '00110111100',
  '01101111110',
  '01111111110',
  '01111111110',
  '00111111100',
  '00011111000',
  '00000000000',
  '11111111111',
];
function mark(el, cell, gapRatio = 0.12) {
  const g = Math.round(cell * gapRatio), w = DROP[0].length * cell, h = DROP.length * cell;
  let s = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" shape-rendering="crispEdges">`;
  DROP.forEach((row, y) => [...row].forEach((c, x) => {
    if (c === '1') s += `<rect x="${x * cell}" y="${y * cell}" width="${cell - g}" height="${cell - g}" fill="${y === DROP.length - 1 ? '#EDEBE6' : '#F2A43A'}"/>`;
  }));
  el.innerHTML = s + '</svg>';
}
document.querySelectorAll('[data-mark]').forEach((el) => mark(el, +el.dataset.mark, el.dataset.gap ? +el.dataset.gap : undefined));
