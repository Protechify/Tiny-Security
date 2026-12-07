const {app,BrowserWindow,ipcMain}=require('electron');
const {restartWarning}=require('../src/update-worker.cjs');
const path=require('node:path');
const assert=require('node:assert/strict');
app.setPath('userData',path.resolve(__dirname,'../../work/revised-desktop-qa/warning-test-profile'));
app.disableHardwareAcceleration();
app.on('window-all-closed',()=>{});
let warning;
class HiddenWindow extends BrowserWindow {
  constructor(options){super({...options,show:false,webPreferences:{...options.webPreferences,offscreen:true,backgroundThrottling:false}});warning=this;}
}
const fake={BrowserWindow:HiddenWindow,ipcMain};
app.whenReady().then(async()=>{
  let code=0;
  try {
    let settled=false;
    const first=restartWarning(fake,()=>false); first.then(()=>{settled=true;});
    await new Promise(resolve=>warning.webContents.once('did-finish-load',resolve));
    ipcMain.emit('update-warning:decision',{sender:{}},'restart');
    await new Promise(resolve=>setTimeout(resolve,100)); assert.equal(settled,false);
    await warning.webContents.executeJavaScript("document.getElementById('cancel').click()");
    assert.equal(await first,false);
    const second=restartWarning(fake,()=>false);
    await new Promise(resolve=>warning.webContents.once('did-finish-load',resolve));
    await warning.webContents.executeJavaScript('const originalNow=Date.now; Date.now=()=>originalNow()+61000; void 0;');
    assert.equal(await second,true);
    const third=restartWarning(fake,()=>true);
    assert.equal(await third,false);
    console.log('Restart warning UI passed: untrusted IPC ignored, Cancel stops restart, countdown and external cancellation work. No restart handler was connected.');
  }catch(error){console.error(error);code=1;}
  finally{for(const win of BrowserWindow.getAllWindows())win.destroy();app.exit(code);}
});
