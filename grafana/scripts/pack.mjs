// Puts the built plugin into the Python package, so that `loglens grafana` can hand it out.
// CI builds it again and fails when the two differ.
import { cpSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const to = here('../../src/loglens/assets/grafana');
rmSync(to, { recursive: true, force: true });
cpSync(here('../dist'), to, { recursive: true, filter: (p) => !/\.map$|\.png$|CHANGELOG\.md$/.test(p) });
for (const file of ['module.js', 'datasource/module.js']) {
  const path = `${to}/${file}`;
  // The source map stays out of the package, so nobody should look for it.
  writeFileSync(path, readFileSync(path, 'utf8').replace(/\n?\/\/# sourceMappingURL=.*\s*$/, '\n'));
}
// The pictures are only for the catalog.
const about = `${to}/plugin.json`;
writeFileSync(about, readFileSync(about, 'utf8').replace(/"screenshots": \[[^\]]*\]/, '"screenshots": []'));
console.log(`packed into ${to}`);
