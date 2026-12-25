// The sources import each other without an ending, as Grafana's own plugins do. Node wants one.
import { existsSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { fileURLToPath } from 'node:url';

registerHooks({
  resolve(name, context, next) {
    if (name.startsWith('.') && !/\.\w+$/.test(name)) {
      const url = new URL(`${name}.ts`, context.parentURL);
      if (existsSync(fileURLToPath(url))) {
        return next(url.href, context);
      }
    }
    return next(name, context);
  },
});
