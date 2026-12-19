// Setup page: shows whether the native helper answers.
const statusEl = document.getElementById('status');
document.getElementById('ext-id').textContent = chrome.runtime.id;
document.getElementById('ext-id2').textContent = chrome.runtime.id;

async function test() {
  statusEl.className = 'status';
  statusEl.textContent = 'Checking…';
  const s = await chrome.runtime.sendMessage({ type: 'ping' });
  if (s && s.ok) {
    statusEl.className = 'status ok';
    statusEl.textContent = `Connected. Helper ${s.version}, engine ${s.engine}. ` +
      (s.appAvailable ? 'The full Zip Checker app is installed too.' : 'The full app (zipcheck.exe) was not found next to the helper, so "Open in app" is hidden.');
  } else {
    statusEl.className = 'status bad';
    statusEl.textContent = s && s.missing
      ? 'Not installed yet. Follow the steps below.'
      : `The helper did not answer: ${(s && s.error) || 'unknown error'}`;
  }
}
document.getElementById('btn-test').addEventListener('click', test);
test();
