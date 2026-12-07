const deadline = Date.now() + 60000;
document.getElementById('cancel').addEventListener('click', () => window.restartWarning.decide('cancel'));
document.getElementById('restart').addEventListener('click', () => window.restartWarning.decide('restart'));
const timer = setInterval(() => {
  const seconds = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
  document.getElementById('count').textContent = String(seconds);
  if (!seconds) { clearInterval(timer); window.restartWarning.decide('restart'); }
}, 1000);
