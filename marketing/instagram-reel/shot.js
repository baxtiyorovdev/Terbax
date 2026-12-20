const {chromium}=require('playwright');
(async()=>{
 const b=await chromium.launch();const p=await b.newPage({viewport:{width:1080,height:1920}});
 const errs=[];p.on('pageerror',e=>errs.push(e.message));p.on('console',m=>{if(m.type()=='error')errs.push(m.text())});
 await p.goto('file://'+__dirname+'/index.html');await p.waitForTimeout(500);
 const ts=process.argv.slice(2).map(Number);
 for(const t of ts){await p.evaluate(t=>seek(t),t);await p.screenshot({path:`prev/t${t}.jpg`,type:'jpeg',quality:70});}
 console.log(errs.join('\n')||'no errors');await b.close();
})();
