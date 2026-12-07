const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('restartWarning', { decide: value => {
  if (value === 'cancel' || value === 'restart') ipcRenderer.send('update-warning:decision', value);
} });
