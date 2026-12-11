import { build } from 'esbuild';
await build({ entryPoints: ['web/app.js'], bundle: true, minify: true, format: 'esm', platform: 'browser', outfile: 'web/dist/app.js' });
console.log('built web/dist/app.js');
