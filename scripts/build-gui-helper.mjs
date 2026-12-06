import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

if (process.platform !== 'win32') {
  console.log('[build-gui-helper] Skipping native Windows GUI helper compilation on', process.platform);
  process.exit(0);
}

const fxDir = path.join(
  process.env.WINDIR ?? 'C:\\Windows',
  'Microsoft.NET',
  'Framework64',
  'v4.0.30319'
);
const cscPath = path.join(fxDir, 'csc.exe');
if (!fs.existsSync(cscPath)) {
  throw new Error(`C# compiler not found at ${cscPath}`);
}

const srcPath = path.join(rootDir, 'native', 'AgyGuiHelper.cs');
const outDir = path.join(rootDir, 'dist', 'native');
const outExe = path.join(outDir, 'agy-gui-helper.exe');
fs.mkdirSync(outDir, { recursive: true });

const refs = [
  path.join(fxDir, 'System.Drawing.dll'),
  path.join(fxDir, 'System.Windows.Forms.dll'),
  path.join(fxDir, 'System.Web.Extensions.dll'),
  path.join(fxDir, 'WPF', 'UIAutomationClient.dll'),
  path.join(fxDir, 'WPF', 'UIAutomationTypes.dll'),
  path.join(fxDir, 'WPF', 'WindowsBase.dll'),
];

const args = [
  '/nologo',
  '/target:exe',
  '/optimize+',
  `/out:${outExe}`,
  ...refs.map((r) => `/reference:${r}`),
  srcPath,
];

execFileSync(cscPath, args, {
  shell: false,
  stdio: 'inherit',
  windowsHide: true,
});
console.log(`[build-gui-helper] Built ${outExe}`);
