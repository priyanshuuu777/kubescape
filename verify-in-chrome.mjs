import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const evidence = process.cwd();
const profile = await mkdtemp(join(tmpdir(), 'kubescape-report-chrome-'));
const chrome = spawn(process.env.CHROME_PATH ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', [
  '--headless', '--remote-debugging-port=0', '--disable-background-networking',
  '--disable-extensions', '--no-first-run', '--user-data-dir=' + profile, 'about:blank',
], { stdio: 'ignore' });
const closed = new Promise(resolve => chrome.once('close', resolve));
let socket;

try {
  let port;
  for (let i = 0; i < 100 && !port; i++) {
    try {
      port = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0];
    } catch {
      await delay(100);
    }
  }
  assert.ok(port, 'Chrome did not start');
  const endpoint = 'http://127.0.0.1:' + port;
  const version = await (await fetch(endpoint + '/json/version')).json();
  const tabs = await (await fetch(endpoint + '/json/list')).json();
  socket = new WebSocket(tabs.find(tab => tab.type === 'page').webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', reject, { once: true });
  });

  let messageID = 0;
  const pending = new Map();
  const requests = [];
  socket.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data);
    if (message.method === 'Network.requestWillBeSent') requests.push(message.params.request.url);
    const reply = pending.get(message.id);
    if (!reply) return;
    pending.delete(message.id);
    if (message.error) reply.reject(new Error(JSON.stringify(message.error)));
    else reply.resolve(message.result);
  });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++messageID;
    pending.set(id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async expression => {
    const result = await send('Runtime.evaluate', { expression, returnByValue: true });
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  };
  const key = async (value, code) => {
    const fields = { key: value, code: value, windowsVirtualKeyCode: code, nativeVirtualKeyCode: code };
    await send('Input.dispatchKeyEvent', { type: 'rawKeyDown', ...fields });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', ...fields });
  };
  const screenshot = async path => {
    const result = await send('Page.captureScreenshot', { format: 'png' });
    await writeFile(path, Buffer.from(result.data, 'base64'));
  };
  await send('Page.enable');
  await send('Network.enable');
  await send('Network.setBlockedURLs', { urls: ['http://*', 'https://*'] });
  await send('Emulation.setDeviceMetricsOverride', {
    width: 1280, height: 850, deviceScaleFactor: 1, mobile: false,
  });
  await send('Page.bringToFront');

  const expected = {
    posture: ['summary', 'details', 'scan-coverage', 'failed-resources'],
    image: ['images-scanned', 'vulnerabilities'],
    'posture-full-coverage': ['summary', 'details', 'failed-resources'],
    combined: ['summary', 'details', 'scan-coverage', 'failed-resources', 'images-scanned', 'vulnerabilities'],
  };
  const reportContent = {};
  const results = { browser: version.Browser, screen: '1280 x 850, scale 1', reports: {} };
  for (const revision of ['before', 'after']) {
    results.reports[revision] = {};
    for (const [name, sections] of Object.entries(expected)) {
      const base = resolve(evidence, revision, name);
      const url = pathToFileURL(base + '.html').href;
      const requested = requests.length;
      await send('Page.navigate', { url });
      let ready = false;
      for (let i = 0; i < 100 && !ready; i++) {
        try {
          ready = await evaluate('document.readyState === "complete" && location.href === ' + JSON.stringify(url));
        } catch {
          // A new local document is replacing the current execution context.
        }
        if (!ready) await delay(50);
      }
      assert.ok(ready, 'Report did not load: ' + url);
      const info = await evaluate(`(() => {
        const nav = document.querySelector('nav');
        const links = Array.from(nav?.querySelectorAll('a') ?? []);
        const ids = Array.from(document.querySelectorAll('[id]'), node => node.id);
        const text = Array.from(document.body.children).filter(node => node !== nav)
          .map(node => node.textContent.trim().replace(/\\s+/g, ' ')).filter(Boolean);
        return {
          links: links.map(link => link.hash.slice(1)),
          headings: Array.from(document.querySelectorAll('h2'), node => node.textContent),
          targetsExist: links.every(link => document.getElementById(link.hash.slice(1))?.tagName === 'H2'),
          uniqueIDs: new Set(ids).size === ids.length,
          logoLoaded: document.querySelector('img.logo').naturalWidth > 0,
          bodyWidth: document.body.getBoundingClientRect().width,
          screenNavigation: nav ? getComputedStyle(nav).display : null,
          text,
        };
      })()`);
      assert.equal(info.logoLoaded, true);
      assert.equal(info.uniqueIDs, true);
      assert.equal(info.targetsExist, true);
      assert.deepEqual(info.links, revision === 'after' ? sections : []);
      if (revision === 'before') reportContent[name] = info.text;
      else assert.deepEqual(info.text, reportContent[name], 'Report content or order changed: ' + name);
      info.reportContentMatches = revision === 'after' ? true : null;
      delete info.text;
      if (name === 'posture' || name === 'image') {
        await screenshot(base + '-screen.png');
      }
      if (revision === 'after') {
        const navigated = [];
        for (const section of sections) {
          await key('Tab', 9);
          assert.equal(await evaluate('document.activeElement.hash'), '#' + section);
          await key('Enter', 13);
          assert.equal(await evaluate('location.hash'), '#' + section);
          assert.equal(await evaluate('document.activeElement.id'), section);
          navigated.push(section);
          // Refocus the link after testing the jump so Tab can test the next entry.
          await evaluate(`document.querySelector('nav a[href="#${section}"]').focus()`);
        }
        info.keyboardLinks = navigated;
      }
      await send('Emulation.setEmulatedMedia', { media: 'print' });
      info.printNavigation = await evaluate('document.querySelector("nav") ? getComputedStyle(document.querySelector("nav")).display : null');
      if (revision === 'after') assert.equal(info.printNavigation, 'none');
      await send('Emulation.setEmulatedMedia', { media: '' });

      if (name === 'posture' || name === 'image') {
        for (const [size, paperWidth, paperHeight] of [['a4', 210 / 25.4, 297 / 25.4], ['letter', 8.5, 11]]) {
          const pdf = await send('Page.printToPDF', {
            landscape: false, displayHeaderFooter: false, printBackground: false,
            paperWidth, paperHeight, scale: 1,
            marginTop: 0.45, marginBottom: 0.45, marginLeft: 0.45, marginRight: 0.45,
          });
          await writeFile(base + '-' + size + '.pdf', Buffer.from(pdf.data, 'base64'));
        }
      }
      info.externalRequests = requests.slice(requested).filter(url => url.startsWith('http:') || url.startsWith('https:'));
      assert.deepEqual(info.externalRequests, []);
      results.reports[revision][name] = info;
    }
  }
  await writeFile(join(evidence, 'browser-results.json'), JSON.stringify(results, null, 2) + '\n');
  console.log(results.browser + ' verified screen navigation, content, offline rendering and printed PDFs.');
} finally {
  socket?.close();
  chrome.kill();
  await closed;
  await rm(profile, { recursive: true, force: true, maxRetries: 3 });
}
