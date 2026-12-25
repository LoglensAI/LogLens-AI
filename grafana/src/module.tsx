import { AppPlugin } from '@grafana/data';
import { App } from './App';
import { Setup } from './pages/Setup';

export const plugin = new AppPlugin().setRootPage(App).addConfigPage({
  title: 'Configuration',
  icon: 'cog',
  body: Setup,
  id: 'configuration',
});
