const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("encShieldDesktop", {
  invoke: (command, args = {}) => ipcRenderer.invoke("encshield:invoke", command, args),
  confirm: (message, title) => ipcRenderer.invoke("encshield:confirm", message, title),
  pickFolder: () => ipcRenderer.invoke("encshield:folder"),
  pickFile: (name, extensions) => ipcRenderer.invoke("encshield:file", name, extensions),
  openExternal: (url) => ipcRenderer.invoke("encshield:external", url),
});
