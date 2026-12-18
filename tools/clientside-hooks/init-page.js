// playwright-cli `browser.initPage` module: installs hooks.js into every page of the context.
// (This playwright-cli version validates `browser.initScript` but never applies it, so initPage is used.)
const fs = require("fs"), path = require("path");
const src = fs.readFileSync(path.join(__dirname, "hooks.js"), "utf8");
const done = new WeakSet();
exports.default = async ({ page }) => {
  const ctx = page.context();
  if (!done.has(ctx)) { done.add(ctx); await ctx.addInitScript(src); }
  await page.evaluate(src).catch(() => {});
};
