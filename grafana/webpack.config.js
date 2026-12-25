// Builds the app and the data source inside of it. Grafana brings React, its own libraries and
// rxjs; only our code is in the result.
const path = require('path');
const Copy = require('copy-webpack-plugin');

const { version, released } = require('./package.json');
const filled = (buffer) =>
  buffer.toString().replaceAll('%PLUGIN_ID%', 'loglensai-loglens-app').replaceAll('%VERSION%', version).replaceAll('%TODAY%', released);

const given = [
  'react', 'react-dom', 'rxjs', 'rxjs/operators', '@emotion/css', 'lodash', 'moment',
  '@grafana/data', '@grafana/runtime', '@grafana/ui', '@grafana/schema',
];

/** @type {import('webpack').Configuration} */
module.exports = (_env, argv) => ({
  mode: argv.mode || 'production',
  target: 'web',
  context: path.join(__dirname, 'src'),
  devtool: 'source-map',
  entry: { module: './module.tsx', 'datasource/module': './datasource/module.ts' },
  externals: given,
  output: {
    path: path.join(__dirname, 'dist'),
    filename: '[name].js',
    library: { type: 'amd' },
    publicPath: 'public/plugins/loglensai-loglens-app/',
    uniqueName: 'loglensai-loglens-app',
    clean: true,
  },
  resolve: { extensions: ['.ts', '.tsx', '.js'] },
  module: {
    rules: [
      {
        test: /\.tsx?$/,
        exclude: /node_modules/,
        use: {
          loader: 'swc-loader',
          options: {
            jsc: {
              target: 'es2020',
              parser: { syntax: 'typescript', tsx: true },
              // React.createElement, so that one build runs with React 18 (Grafana 11 and 12) and 19.
              transform: { react: { runtime: 'classic' } },
            },
          },
        },
      },
    ],
  },
  plugins: [
    new Copy({
      patterns: [
        { from: 'plugin.json', to: '.', transform: filled },
        { from: 'datasource/plugin.json', to: 'datasource', transform: filled },
        { from: 'img', to: 'img' },
        { from: 'datasource/img', to: 'datasource/img' },
        { from: '../README.md', to: '.' },
        { from: '../CHANGELOG.md', to: '.' },
        { from: '../../LICENSE', to: 'LICENSE', toType: 'file' },
      ],
    }),
  ],
  performance: { hints: false },
});
