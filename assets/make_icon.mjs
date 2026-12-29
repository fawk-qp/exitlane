// Run with Node.js and Microsoft Edge. No npm dependencies.
import {execFileSync} from 'node:child_process';
import {existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

const edge = [process.env['ProgramFiles(x86)'], process.env.ProgramFiles, process.env.LOCALAPPDATA]
  .filter(Boolean).map(root => join(root, 'Microsoft/Edge/Application/msedge.exe')).find(existsSync);
if (!edge) throw new Error('Microsoft Edge was not found');

const allSizes = [16, 24, 32, 48, 64, 256];
const faviconSizes = [48, 64, 256];
const svgText = readFileSync(new URL('icon.svg', import.meta.url), 'utf8');
const work = mkdtempSync(join(tmpdir(), 'exitlane-icon-'));

function buildIco(sizeList, bySize) {
  const directory = Buffer.alloc(6 + 16 * sizeList.length);
  directory.writeUInt16LE(1, 2);
  directory.writeUInt16LE(sizeList.length, 4);
  let offset = directory.length;
  sizeList.forEach((s, i) => {
    const frame = bySize[s];
    const entry = 6 + 16 * i;
    directory[entry] = directory[entry + 1] = s % 256;
    directory.writeUInt16LE(1, entry + 4);
    directory.writeUInt16LE(32, entry + 6);
    directory.writeUInt32LE(frame.length, entry + 8);
    directory.writeUInt32LE(offset, entry + 12);
    offset += frame.length;
  });
  return Buffer.concat([directory, ...sizeList.map(s => bySize[s])]);
}

try {
  // Render each size directly from vector SVG at deviceScaleFactor=1.
  const imgs = allSizes.map(s => {
    const sizedSvg = svgText
      .replace(/width="[^"]*"/, `width="${s}"`)
      .replace(/height="[^"]*"/, `height="${s}"`);
    const b64 = Buffer.from(sizedSvg, 'utf8').toString('base64');
    return `<img data-size="${s}" width="${s}" height="${s}" src="data:image/svg+xml;base64,${b64}">`;
  }).join('\n');

  const page = join(work, 'render.html');
  writeFileSync(page, `<!doctype html>
${imgs}
<pre></pre>
<script>
window.onload = () => {
  const out = [...document.querySelectorAll('img')].map(img => {
    const s = Number(img.dataset.size);
    const c = document.createElement('canvas');
    c.width = c.height = s;
    const ctx = c.getContext('2d');
    ctx.drawImage(img, 0, 0, s, s);
    return c.toDataURL('image/png').split(',')[1];
  });
  document.querySelector('pre').textContent = JSON.stringify(out);
};
</script>`);

  const html = execFileSync(edge, [
    '--headless=new',
    '--force-device-scale-factor=1',
    '--disable-background-networking',
    '--disable-extensions',
    '--no-first-run',
    '--no-default-browser-check',
    `--user-data-dir=${join(work, 'profile')}`,
    '--dump-dom',
    pathToFileURL(page).href
  ], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 30000});

  const frames = JSON.parse(html.match(/<pre>(\[.*?\])<\/pre>/)[1]).map(data => Buffer.from(data, 'base64'));
  const bySize = Object.fromEntries(allSizes.map((s, i) => [s, frames[i]]));

  // Desktop shortcut icon (full 16..256 set)
  const desktopIco = buildIco(allSizes, bySize);
  // Web/Edge favicon (only 48, 64, 256 so Edge never grabs & upscales 16/24px)
  const faviconIco = buildIco(faviconSizes, bySize);

  writeFileSync(new URL('icon.png', import.meta.url), bySize[256]);
  writeFileSync(new URL('favicon.ico', import.meta.url), faviconIco);
  for (const file of ['icon.ico', '../icon.ico']) {
    writeFileSync(new URL(file, import.meta.url), desktopIco);
  }
} finally {
  rmSync(work, {recursive: true, force: true, maxRetries: 5});
}
