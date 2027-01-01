const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("encShieldDesktop", {
  invoke: (command, args = {}) => ipcRenderer.invoke("encshield:invoke", command, args),
  canElevateProcessAudit: () => ipcRenderer.invoke("encshield:can-elevate-process-audit"),
  elevateProcessAudit: () => ipcRenderer.invoke("encshield:elevate-process-audit"),
  elevateRecovery: () => ipcRenderer.invoke("encshield:elevate-recovery"),
  confirm: (message, title, labels) => ipcRenderer.invoke("encshield:confirm", message, title, labels),
  pickFolder: () => ipcRenderer.invoke("encshield:folder"),
  pickFile: (name, extensions) => ipcRenderer.invoke("encshield:file", name, extensions),
  openExternal: (url) => ipcRenderer.invoke("encshield:external", url),
});
