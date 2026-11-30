const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('companion', {
  getInfo: () => ipcRenderer.invoke('companion:get-info'),
  getStatus: () => ipcRenderer.invoke('companion:get-status'),
  pair: value => ipcRenderer.invoke('companion:pair', value),
  unpair: () => ipcRenderer.invoke('companion:unpair'),
  onUpdate: callback => {
    const listener = (_event, message) => callback(message);
    ipcRenderer.on('companion:update', listener);
    return () => ipcRenderer.removeListener('companion:update', listener);
  },
});
