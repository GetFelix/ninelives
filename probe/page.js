const {chromium} = require('playwright-core');
(async () => {
  const b = await chromium.launch({channel: 'chrome'});
  for (const [n, w, h, u, t, full] of [['quick-start', 1200, 900, 'quick-start/', 'dark', true], ['quick-start-phone', 400, 860, 'quick-start/', 'light', true], ['home', 1200, 800, '', 'dark', false]]) {
    const p = await b.newPage({viewport: {width: w, height: h}, colorScheme: t, reducedMotion: 'reduce'});
    await p.route('https://ninelives.getfelix.dev/**', async r => {const x = await fetch(r.request().url().replace('https://ninelives.getfelix.dev','http://127.0.0.1:8099')); await r.fulfill({status: x.status, contentType: x.headers.get('content-type'), headers: {'access-control-allow-origin': '*'}, body: Buffer.from(await x.arrayBuffer())})}); await p.goto('http://127.0.0.1:8099/' + u); await p.evaluate(async()=>{for(let y=0;y<document.body.scrollHeight;y+=500){scrollTo(0,y);await new Promise(r=>setTimeout(r,120))}scrollTo(0,0)}); await p.waitForTimeout(1500);
    await p.screenshot({path: `/tmp/s/${n}.png`, fullPage: full});
  }
  await b.close();
})();
