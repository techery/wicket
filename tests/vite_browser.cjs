// Chromium is an external client of the restricted npm process.
const fs = require('node:fs/promises');
const { chromium } = require(require('node:path').resolve(process.env.WICKET_E2E_PLAYWRIGHT));

async function exercise(url, file) {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    const connected = page.waitForEvent('console', {
      predicate: message => message.text().includes('[vite] connected.'),
      timeout: 15000,
    });
    await Promise.all([connected, page.goto(url)]);
    await page.getByRole('heading', {name: 'Before edit', exact: true}).waitFor();
    const initial = await fs.readFile(file, 'utf8');
    await fs.writeFile(file, initial.replace('Before edit', 'After edit'));
    await page.getByRole('heading', {name: 'After edit', exact: true}).waitFor({timeout: 15000});
    console.log('Chromium received the page update from Vite');
  } finally {
    await browser.close();
  }
}
exercise(...process.argv.slice(2)).catch(error => { console.error(error); process.exitCode = 1; });
