const {chromium} = require('playwright-core');
(async () => {
  const b = await chromium.launch({channel: 'chrome'});
  for (const [n, w, h, u, t, full] of [['quick-start', 1200, 900, 'quick-start/', 'dark', true], ['quick-start-phone', 400, 860, 'quick-start/', 'light', true], ['home', 1200, 800, '', 'dark', false]]) {
    const p = await b.newPage({viewport: {width: w, height: h}, colorScheme: t, reducedMotion: 'reduce'});
    await p.goto('http://127.0.0.1:8099/' + u); await p.evaluate(async()=>{for(let y=0;y<document.body.scrollHeight;y+=500){scrollTo(0,y);await new Promise(r=>setTimeout(r,120))}scrollTo(0,0)}); await p.waitForTimeout(1500);
    console.log(n, await p.evaluate(()=>{const f=document.querySelector('figure');return f?getComputedStyle(f).margin+' '+getComputedStyle(f.querySelector('img')).borderRadius+' '+[...document.styleSheets].map(x=>x.href+':'+x.cssRules.length).join(' ')+' '+f.parentElement.className:''})); await p.screenshot({path: `/tmp/s/${n}.png`, fullPage: full});
  }
  await b.close();
})();
