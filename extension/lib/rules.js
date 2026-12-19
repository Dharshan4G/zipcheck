// Which downloads to check, and the name-only checks used when the native host is not installed.
// The lists mirror native-host/zc_host.c so both paths agree.

const set = (s) => new Set(s.split(' '));

export const ZIP_EXT = set('zip zipx jar apk docx xlsx pptx docm xlsm pptm odt ods odp epub');
export const EXEC_EXT = set('exe scr com pif cpl msi msp mst msc dll sys ocx drv hta jar appx appxbundle msix msixbundle appinstaller application gadget reg inf xll xlam ppam wll elf bin run app pkg dmg deb rpm');
export const SCRIPT_EXT = set('bat cmd ps1 psm1 psd1 ps1xml psc1 vbs vbe js jse wsf wsh wsc sct sh bash py pyw pl rb php applescript scpt command');
export const SHORTCUT_EXT = set('lnk url scf website desktop settingcontent-ms library-ms searchconnector-ms chm iqy slk theme themepack diagcab');
export const DISKIMG_EXT = set('iso img vhd vhdx udf');
export const MACRO_EXT = set('docm dotm xlsm xltm xlsb pptm potm ppsm sldm accde mde mdb accdb');
export const OTHER_ARCHIVE_EXT = set('rar 7z gz tgz bz2 xz tar cab arj lzh ace z zst');
const DECOY_EXT = set('pdf doc docx xls xlsx ppt pptx txt rtf jpg jpeg png gif bmp mp3 mp4 avi mov csv html htm odt zip rar invoice scan resume cv offer');

const BIDI = /[\u200e\u200f\u202a-\u202e\u2066-\u2069\u061c]/;

export function baseName(path) {
  const i = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
  return i >= 0 ? path.slice(i + 1) : path;
}

export function extsOf(name) {
  return name.split('.').slice(1).map((e) => e.trim().toLowerCase()).filter((e) => e && e.length < 32);
}

const runsCode = (e) => EXEC_EXT.has(e) || SCRIPT_EXT.has(e) || SHORTCUT_EXT.has(e);

// A risky download is always checked, whatever its size.
export function isRisky(name) {
  const exts = extsOf(name);
  const e = exts[exts.length - 1];
  if (BIDI.test(name) || / {5}/.test(name)) return true;
  return ZIP_EXT.has(e) || runsCode(e) || DISKIMG_EXT.has(e) || MACRO_EXT.has(e) || OTHER_ARCHIVE_EXT.has(e);
}

const POINTS = { critical: 100, high: 40, medium: 15, low: 5, info: 0 };

export function verdictFor(findings) {
  let score = 0;
  let critical = false;
  for (const f of findings) {
    score += POINTS[f.severity] || 0;
    if (f.severity === 'critical') critical = true;
  }
  return { verdict: critical || score >= 80 ? 'malicious' : score >= 15 ? 'suspicious' : 'clean', score };
}

// Name-only checks: the file content is not read. Used when the native host is missing.
export function nameOnlyFindings(name) {
  const out = [];
  const add = (severity, check, message) => out.push({ severity, check, message, entry: null });
  const exts = extsOf(name);
  const ext = exts[exts.length - 1];
  const prev = exts[exts.length - 2];

  if (BIDI.test(name)) add('critical', 'bidi-filename', 'The file name contains an invisible right-to-left character, a trick that hides the real file type');
  if (runsCode(ext) && DECOY_EXT.has(prev)) add('critical', 'double-extension', `Disguised program: the name ends in .${prev}.${ext}, so it looks like a .${prev} but it runs as a .${ext}`);
  else if (runsCode(ext) && / {5}/.test(name)) add('high', 'padded-name', `The name is padded with spaces to push the real .${ext} extension out of sight`);

  if (EXEC_EXT.has(ext) || SCRIPT_EXT.has(ext)) add('medium', 'runs-code', `This is a ${SCRIPT_EXT.has(ext) ? 'script' : 'program'} (.${ext}). Run it only if you expected it from a source you trust`);
  else if (SHORTCUT_EXT.has(ext)) add('high', 'shortcut', `A .${ext} shortcut file can start a program or connect to a remote server when opened`);
  else if (DISKIMG_EXT.has(ext)) add('medium', 'disk-image', `A .${ext} disk image is often used to deliver malware`);
  else if (MACRO_EXT.has(ext)) add('medium', 'macro-document', `A .${ext} document can contain macros. Do not click "Enable content" unless you trust the sender`);
  else if (ZIP_EXT.has(ext)) add('low', 'not-inspected', 'The inside of this archive was not checked, because the Zip Checker helper is not installed');
  return out;
}
