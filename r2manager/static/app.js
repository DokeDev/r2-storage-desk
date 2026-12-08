const $=id=>document.getElementById(id);let csrf='',lastStatus='',job=null,currentPage=1,total=0,dirPrefix='',dirToken=null,detailKey='',busy=false;
let resultPrefix='',pageItems=[],selected=new Map(),gallery=[],galleryIndex=-1,listingRequest=0,batching=false;
const typeOptions={image:'图片',video:'视频',audio:'音频',document:'文档',archive:'压缩包'};
const names={...typeOptions,code:'数据文件',other:'未分类'};
function notice(s,error=false){$('notice').textContent=s;$('notice').className=error?'error':''}
async function api(path,body){const r=await fetch('/api/'+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body)});if(!r.ok){let msg;try{msg=(await r.json()).detail}catch{msg=await r.text().catch(()=>r.statusText)}throw Error(typeof msg==='string'?msg:JSON.stringify(msg))}return r.json()}
function safe(fn){return async(...args)=>{try{await fn(...args)}catch(e){notice(e.message,true)}}}
function bytes(n){if(n===0)return '0 B';let i=Math.min(3,Math.floor(Math.log(n)/Math.log(1024)));return (n/1024**i).toFixed(i?1:0)+' '+['B','KiB','MiB','GiB'][i]}
function time(s){return new Date(s).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',hour12:false})}
function split(s){return s.split(/[,，\n]+/).map(x=>x.trim()).filter(Boolean)}
function num(id,m=1){return $(id).value===''?null:Number($(id).value)*m}
function data(){return {connection_id:$('connection').value,bucket:$('bucket').value,prefixes:$('all').checked?['']:split($('prefixes').value),recursive:$('recursive').checked,file_types:[...document.querySelectorAll('#types input:checked')].map(x=>x.value),extensions:split($('extensions').value),exclude_prefixes:split($('excludes').value),keyword:$('keyword').value,modified_before_days:num('age'),first_seen_before_days:num('first-age'),modified_after:$('after').value?new Date($('after').value).toISOString():null,modified_before:$('before').value?new Date($('before').value).toISOString():null,size_min:num('min',1048576),size_max:num('max',1048576),zero_only:$('zero').checked}}
function summary(s){let rules=['同时满足全部条件',s.prefixes.length?s.prefixes.map(p=>p||'整个桶').join('、'):'尚未选择范围',s.recursive?'包含子目录':'仅当前层',s.file_types.length?s.file_types.map(t=>names[t]).join('、'):'全部类型'];if(s.extensions.length)rules.push('后缀 '+s.extensions.join('、'));if(s.keyword)rules.push('路径包含 '+s.keyword);if(s.exclude_prefixes.length)rules.push('排除 '+s.exclude_prefixes.join('、'));if(s.modified_before_days!==null)rules.push('最后修改超过 '+s.modified_before_days+' 天');if(s.first_seen_before_days!==null)rules.push('首次发现超过 '+s.first_seen_before_days+' 天');if(s.modified_after)rules.push('最后修改起始 '+time(s.modified_after));if(s.modified_before)rules.push('最后修改截止 '+time(s.modified_before));if(s.size_min!==null)rules.push('至少 '+bytes(s.size_min));if(s.size_max!==null)rules.push('至多 '+bytes(s.size_max));if(s.zero_only)rules.push('零字节普通文件');rules.push('访问/引用未知');return rules.join(' · ')}
function rule(){$('rule').textContent=summary(data());backupRule()}
function connForm(){let d=Object.fromEntries(new FormData($('connect')));d.buckets=split(d.buckets);return d}
async function loadConnections(selected){let rows=await api('connections');$('connection').replaceChildren(new Option('选择连接',''));rows.forEach(x=>$('connection').add(new Option(x.name+(x.demo?'（模拟）':''),x.id)));restoreConnections(rows);document.dispatchEvent(new CustomEvent('connections-updated',{detail:rows}));if(selected){$('connection').value=selected;await loadBuckets()}}
async function loadBuckets(){if(!$('connection').value)return;let b=await api('connections/'+$('connection').value+'/buckets');$('bucket').replaceChildren(new Option('选择桶',''));b.forEach(x=>$('bucket').add(new Option(x,x)));$('directories').textContent='请选择桶';$('prefixes').value='';$('all').checked=false;if(b.length===1){$('bucket').value=b[0];await browse('')}rule()}
async function browse(prefix,append=false){if(!$('bucket').value)return;dirPrefix=prefix;renderCrumbs('source-crumbs',prefix,p=>browse(p));$('source-up').disabled=!prefix;$('scan-current').disabled=false;let q=new URLSearchParams({bucket:$('bucket').value,prefix});if(append&&dirToken)q.set('token',dirToken);const r=await api('connections/'+$('connection').value+'/prefixes?'+q);if(!append)$('directories').replaceChildren();dirToken=r.next_token;$('more-dirs').hidden=!dirToken;for(const p of r.prefixes){let row=document.createElement('div');row.className='dir';let check=document.createElement('input');check.type='checkbox';check.checked=!$('all').checked&&split($('prefixes').value).includes(p);check.dataset.prefix=p;check.setAttribute('aria-label','选择 '+p);check.onchange=()=>{let v=new Set(split($('prefixes').value));check.checked?v.add(p):v.delete(p);$('prefixes').value=[...v].join('\n');$('all').checked=false;syncChecks();rule()};let btn=document.createElement('button');btn.textContent='▱ '+p;btn.onclick=safe(()=>browse(p));row.append(check,btn);$('directories').append(row)}if(!r.prefixes.length&&!append)$('directories').textContent='当前目录没有子目录；可在范围框中指定当前前缀。'}
async function history(){let rows=await api('scans');document.dispatchEvent(new CustomEvent('scans-updated',{detail:rows}));$('history').replaceChildren();for(const x of rows){let b=document.createElement('button');b.textContent=time(x.created)+' · '+x.status;b.onclick=safe(async()=>{setJob(x.id);await refresh()});$('history').append(b)}}
async function refresh(){if(!job||busy)return;busy=true;try{let j=await api('scans/'+job);$('stats').replaceChildren();for(const [v,l] of [[({running:'扫描中',paused:'已暂停',completed:'已完成',cancelled:'已取消',failed:'失败'})[j.status],'任务状态'],[j.scanned.toLocaleString(),'已扫描对象'],[j.matched.toLocaleString(),'符合条件'],[bytes(j.bytes),'命中容量']]){let div=document.createElement('div');div.textContent=v;let span=document.createElement('span');span.textContent=l;div.append(span);$('stats').append(div)}$('coverage').textContent=(j.error||j.coverage.message)+' · 规则：'+summary(j.config)+(j.status==='completed'?'':' · 未完成任务仅代表部分清单');$('distribution').textContent='类型分布：'+Object.entries(j.types).map(([k,v])=>(names[k]||k)+' '+v.count+' 个 / '+bytes(v.bytes)).join(' · ')+'\n目录分布：'+Object.entries(j.folders).map(([k,v])=>k+' '+v.count+' 个 / '+bytes(v.bytes)).join(' · ');if(lastStatus!==j.status){lastStatus=j.status;await history()}$('pause').disabled=j.status!=='running';$('resume').disabled=!['paused','failed'].includes(j.status);$('cancel').disabled=!['running','paused','failed'].includes(j.status);$('csv').disabled=$('json').disabled=false;await loadRows()}finally{busy=false}}
function query(){return new URLSearchParams({q:$('search').value,sort:$('sort').value,descending:!['key','extension'].includes($('sort').value),prefix:resultPrefix,recursive:$('result-recursive').checked})}
function setJob(id){job=id;currentPage=1;resultPrefix='';selected.clear();lastStatus='';$('result-recursive').checked=true;selectionInfo()}
function renderCrumbs(id,prefix,callback){
    const nav=$(id);nav.replaceChildren();
    function crumb(name,path){const b=document.createElement('button');b.textContent=name;b.onclick=safe(()=>callback(path));nav.append(b)}
    crumb('根目录','');let path='';const parts=prefix.split('/');parts.pop();
    for(const part of parts){path+=part+'/';nav.append(document.createTextNode(' / '));crumb(part||'(空路径段)',path)}
}
function parentPrefix(prefix){const pos=prefix.slice(0,-1).lastIndexOf('/');return pos<0?'':prefix.slice(0,pos+1)}
function selectionInfo(){
    $('queue-cleanup').disabled=!selected.size;for(const id of ['files-copy','files-move'])$(id).disabled=!selected.size;$('files-rename').disabled=selected.size!==1;
    const size=[...selected.values()].reduce((a,b)=>a+b,0);
    $('selection-info').textContent='已选 '+selected.size+' 个文件 · '+bytes(size);
    for(const id of ['clear-selection','copy-paths'])$(id).disabled=!selected.size;
    $('batch-download').disabled=!selected.size||batching;
    $('select-page').textContent=pageItems.length&&pageItems.every(o=>selected.has(o.key))?'取消当前页选择':'选中当前页';
    for(const input of document.querySelectorAll('#results input[data-key]'))input.checked=selected.has(input.dataset.key);
}
async function openFolder(prefix){resultPrefix=prefix;currentPage=1;selected.clear();$('result-recursive').checked=false;selectionInfo();await loadRows()}
async function loadRows(){
    const q=query();q.set('page',currentPage);q.set('page_size',50);
    const currentJob=job,request=++listingRequest;
    const [r,folders]=await Promise.all([api('scans/'+job+'/objects?'+q),api('scans/'+job+'/folders?'+new URLSearchParams({prefix:resultPrefix,q:$('search').value}))]);
    if(currentJob!==job||request!==listingRequest)return;
    total=r.total;pageItems=r.items;gallery=pageItems.filter(o=>o.type==='image');
    renderCrumbs('result-crumbs',resultPrefix,openFolder);$('result-up').disabled=!resultPrefix;
    $('result-folders').replaceChildren();
    for(const prefix of folders.prefixes){let b=document.createElement('button');b.textContent='▱ '+prefix.slice(resultPrefix.length);b.onclick=safe(()=>openFolder(prefix));$('result-folders').append(b)}
    $('results').replaceChildren();
    for(const o of r.items){
        let tr=document.createElement('tr'),selectCell=document.createElement('td'),check=document.createElement('input');
        check.type='checkbox';check.dataset.key=o.key;check.setAttribute('aria-label','选择文件 '+o.key);check.checked=selected.has(o.key);
        check.onchange=()=>{if(check.checked)selected.set(o.key,o.size);else selected.delete(o.key);selectionInfo()};selectCell.append(check);tr.append(selectCell);
        for(const [i,v] of [o.key,names[o.type]||o.type,bytes(o.size),time(o.modified),time(o.first_seen),o.protected?'未知 / 已保护':'未知 / 未保护'].entries()){
            let td=document.createElement('td');
            if(i===0){
                if($('thumbnails').checked&&canImage(o)&&lastStatus!=='running'){
                    let img=document.createElement('img');img.className='thumbnail';img.loading='lazy';img.alt='图片缩略图';img.src=imageUrl(o.key);img.onerror=()=>{img.replaceWith(document.createTextNode('预览不可用 '))};img.onclick=()=>showDetail(o,true);td.append(img);
                }
                let button=document.createElement('button');button.className='file-name';button.textContent=v;button.onclick=()=>showDetail(o,o.type==='image');td.append(button);
                let small=document.createElement('small');small.textContent=o.reason;td.append(small);
            }else td.textContent=v;
            tr.append(td);
        }
        let td=document.createElement('td'),b=document.createElement('button');b.textContent='查看';b.onclick=()=>showDetail(o);td.append(b);tr.append(td);$('results').append(tr);
    }
    if(!r.items.length){let tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=8;td.className='empty';td.textContent=folders.prefixes.length?'当前层没有文件，请进入上面的文件夹或开启“显示子目录文件”':'暂无符合条件的文件';tr.append(td);$('results').append(tr)}
    $('page').textContent='第 '+currentPage+' / '+Math.max(1,Math.ceil(total/50))+' 页 · '+total+' 个结果';$('prev').disabled=currentPage<=1;$('next').disabled=currentPage*50>=total;
    $('select-page').disabled=!r.items.length;$('select-all').disabled=!total||lastStatus==='running';selectionInfo();
}
function canImage(o){return ['jpg','jpeg','png','gif','webp','avif'].includes(o.extension)&&o.size<=5*1024*1024}
function imageUrl(key){return '/api/scans/'+job+'/image?'+new URLSearchParams({key})}
function showDetail(o,previewImage=false){
    detailKey=o.key;galleryIndex=gallery.findIndex(x=>x.key===o.key);$('metadata').textContent=JSON.stringify(o,null,2);$('preview-text').textContent='';$('image-status').textContent='';$('image').hidden=true;$('image').removeAttribute('src');
    $('image-position').textContent=galleryIndex<0?'非图片文件':'本页图片 '+(galleryIndex+1)+' / '+gallery.length;
    $('image-prev').disabled=galleryIndex<=0;$('image-next').disabled=galleryIndex<0||galleryIndex>=gallery.length-1;
    $('image-preview').disabled=!canImage(o);
    if(o.type==='image'&&!canImage(o))$('image-status').textContent='此图片格式或大小不支持内嵌预览，可下载原文件。SVG 仅支持纯文本查看。';
    if(!$('detail').open)$('detail').showModal();
    if(previewImage&&canImage(o))loadImage();
}
function loadImage(){
    $('image-status').textContent='正在读取图片…';$('image').hidden=false;
    $('image').onload=()=>{$('image-status').textContent=''};
    $('image').onerror=()=>{$('image-status').textContent='图片读取失败；模拟对象没有真实图片内容，真实对象可能已变化。';$('image').hidden=true};
    $('image').src=imageUrl(detailKey);
}

for(const [v,n] of Object.entries(typeOptions)){let l=document.createElement('label'),i=document.createElement('input');i.type='checkbox';i.value=v;l.append(i,document.createTextNode(n));$('types').append(l)}
$('connect').onsubmit=safe(async e=>{e.preventDefault();const c=await api('connections',connForm());$('connect').reset();await loadConnections(c.id);notice('连接已通过只读测试并保存')});$('test').onclick=safe(async()=>notice((await api('connections/test',connForm())).message));$('demo').onclick=safe(async()=>{let c=await api('connections',{name:'演示工作区',demo:true});await loadConnections(c.id);$('prefixes').value='media/\ndocs/';rule();syncChecks();notice('模拟数据已就绪：1259 个对象，含多页清单、子目录和空文件；点击开始扫描')});$('connection').onchange=safe(loadBuckets);$('bucket').onchange=safe(async()=>{$('prefixes').value='';$('all').checked=false;await browse('');rule()});$('root').onclick=safe(()=>browse(''));$('more-dirs').onclick=safe(()=>browse(dirPrefix,true));function syncChecks(){const selected=new Set(split($('prefixes').value));for(const input of document.querySelectorAll('#directories input'))input.checked=!$('all').checked&&selected.has(input.dataset.prefix)}
document.addEventListener('input',event=>{
    // Checkbox input fires before change. Do not overwrite it from the old prefix list.
    if(event.target===$('prefixes')){
        $('all').checked=false;
        syncChecks();
    }
    rule();
});
document.addEventListener('change',event=>{
    if(event.target===$('all'))syncChecks();
    rule();
});
$('start').onclick=safe(async()=>{let s=data();if(!s.connection_id||!s.bucket||!s.prefixes.length)throw Error('请先选择连接、桶和至少一个目录，或显式勾选整个桶');setJob((await api('scans',s)).id);await refresh();await history();notice('只读扫描已启动；不会下载全部对象或修改 R2 文件')});for(const action of ['pause','resume','cancel'])$(action).onclick=safe(async()=>{await api('scans/'+job+'/'+action,{});await refresh();await history()});$('search').onchange=safe(async()=>{if(job){currentPage=1;selected.clear();selectionInfo();await loadRows()}});$('sort').onchange=safe(async()=>{if(job){currentPage=1;await loadRows()}});$('prev').onclick=safe(async()=>{currentPage--;await loadRows()});$('next').onclick=safe(async()=>{currentPage++;await loadRows()});for(const f of ['csv','json'])$(f).onclick=()=>{if(job){let q=query();q.set('format',f);window.location.href='/api/scans/'+job+'/export?'+q}};$('close').onclick=()=>$('detail').close();$('preview').onclick=safe(async()=>{const r=await fetch('/api/scans/'+job+'/preview?'+new URLSearchParams({key:detailKey}));if(!r.ok)throw Error('预览读取失败');$('preview-text').textContent=await r.text()});
safe(async()=>{let s=await api('session');csrf=s.csrf_token;$('credential-note').textContent=s.persistent_credentials?'密钥由环境主密钥加密保存。':'密钥仅保存在服务端内存，重启后需重新连接。';await loadConnections();await history();rule();setInterval(safe(async()=>{if(lastStatus==='running')await refresh()}),1800)})();

$('image-preview').onclick=loadImage;
$('download').onclick=()=>{if(job)window.open('/api/scans/'+job+'/download?'+new URLSearchParams({key:detailKey}),'_blank','noopener,noreferrer')};
$('image-prev').onclick=()=>{if(galleryIndex>0)showDetail(gallery[galleryIndex-1],true)};
$('image-next').onclick=()=>{if(galleryIndex+1<gallery.length)showDetail(gallery[galleryIndex+1],true)};
$('detail').addEventListener('keydown',e=>{if(e.target.tagName==='INPUT'||e.target.tagName==='TEXTAREA')return;if(e.key==='ArrowLeft')$('image-prev').click();if(e.key==='ArrowRight')$('image-next').click()});
$('source-up').onclick=safe(()=>browse(parentPrefix(dirPrefix)));
$('scan-current').onclick=()=>{if(!dirPrefix){$('all').checked=true}else{const v=new Set(split($('prefixes').value));v.add(dirPrefix);$('prefixes').value=[...v].join('\n');$('all').checked=false}syncChecks();rule()};
$('result-up').onclick=safe(()=>openFolder(parentPrefix(resultPrefix)));
$('result-recursive').onchange=safe(async()=>{if(job){currentPage=1;selected.clear();selectionInfo();await loadRows()}});
$('thumbnails').onchange=safe(async()=>{if(job)await loadRows()});
$('select-page').onclick=()=>{const all=pageItems.every(o=>selected.has(o.key));for(const o of pageItems){if(all)selected.delete(o.key);else selected.set(o.key,o.size)}selectionInfo()};
$('clear-selection').onclick=()=>{selected.clear();selectionInfo()};
$('select-all').onclick=safe(async()=>{const id=job,filter=query().toString();const r=await api('scans/'+id+'/selection?'+filter);if(id!==job||filter!==query().toString())return;selected=new Map(r.items.map(o=>[o.key,o.size]));selectionInfo();notice('已选中当前全部筛选结果，共 '+r.total+' 个文件，不包含其他目录或搜索结果')});
async function copyText(text){if(!navigator.clipboard)throw Error('当前浏览器不支持剪贴板，请从详情复制路径');await navigator.clipboard.writeText(text);notice('已复制对象路径')}
$('copy-key').onclick=safe(()=>copyText(detailKey));$('copy-paths').onclick=safe(()=>copyText([...selected.keys()].join('\n')));
$('batch-download').onclick=safe(async()=>{
    if(selected.size>100)throw Error('每批最多下载 100 个文件，请减少选择');
    if([...selected.values()].reduce((a,b)=>a+b,0)>256*1024*1024)throw Error('每批最多 256 MiB，请减少选择');
    const id=job,keys=[...selected.keys()];batching=true;$('batch-download').disabled=true;notice('正在打包 '+keys.length+' 个文件，请等待下载；模拟数据仅生成占位说明文件。');
    try{
        const r=await fetch('/api/batch-downloads',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({scan_id:id,keys})});
        if(!r.ok){const error=await r.json();throw Error(typeof error.detail==='string'?error.detail:'打包请求无效')}
        const blob=await r.blob(),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='r2-selected.zip';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);notice('ZIP 已生成，共 '+keys.length+' 个文件');
    }finally{batching=false;selectionInfo()}
});

let backupId=null,backupStatus='',backupBusy=false;
const backupLabels={running:'备份中',paused:'已暂停',completed:'已完成',completed_with_errors:'部分失败',failed:'任务失败',cancelled:'已取消'};
function backupRule(){const cid=$('connection').value,bucket=$('bucket').value;let prefixes=$('backup-scope').value==='bucket'?['']:split($('prefixes').value);$('backup-rule').textContent=(cid?$('connection').selectedOptions[0].textContent:'未选择连接')+' · '+(bucket||'未选择桶')+' · '+(prefixes.length?prefixes.map(p=>p||'整个桶').join('、'):'未选择目录')+' · 全部类型，包含子目录';return prefixes}
async function backupHistory(){const rows=await api('backups');$('backup-history').replaceChildren();for(const row of rows){const b=document.createElement('button');b.textContent=time(row.created)+' · '+row.config.bucket+' · '+(row.config.demo?'模拟 · ':'')+(backupLabels[row.status]||row.status);b.onclick=safe(async()=>{backupId=row.id;await backupRefresh()});$('backup-history').append(b)}}
async function backupRefresh(){if(!backupId||backupBusy)return;backupBusy=true;try{const id=backupId,j=await api('backups/'+id);if(id!==backupId)return;const changed=backupStatus!==j.status;backupStatus=j.status;if(changed)await backupHistory();$('backup-stats').replaceChildren();for(const [value,label] of [[backupLabels[j.status]||j.status,j.listing_complete?'对象清单列举完成':'正在列举对象'],[j.done.toLocaleString()+' / '+(j.total-j.directories).toLocaleString(),'已完成 / 文件总数'],[bytes(j.downloaded)+' / '+bytes(j.bytes),j.config.demo?'模拟逻辑进度（非实际下载量）':'已落盘 / 计划容量'],[j.failed,'失败文件']]){let div=document.createElement('div');div.textContent=value;let span=document.createElement('span');span.textContent=label;div.append(span);$('backup-stats').append(div)}$('backup-info').textContent=(j.config.demo?'模拟任务仅保存占位说明文件。 ':'')+'范围：'+j.config.bucket+' / '+j.config.prefixes.map(p=>p||'整个桶').join('、')+'；本机路径：'+j.config.root+'；'+(j.error||'完成文件会以 SHA-256 核验；分页清单不等于同一时刻快照。')+(j.worker_active?' 正在处理或保存清单，请稍候。':'');$('backup-pause').disabled=j.status!=='running';$('backup-resume').disabled=!['paused','failed','completed_with_errors','completed'].includes(j.status)||j.worker_active;$('backup-resume').textContent=j.status==='completed'?'校验本地文件 / 续备':'继续 / 重试失败项';$('backup-cancel').disabled=!['running','paused','failed','completed_with_errors'].includes(j.status);$('backup-manifest').disabled=false;$('backup-failures').textContent=j.failures.map(f=>f.key+'：'+f.error).join('\n');if(j.failed>j.failures.length)$('backup-failures').textContent+='\n仅显示前 30 项，全部失败项见备份清单。';}finally{backupBusy=false}}
$('backup-create').onclick=safe(async()=>{const prefixes=backupRule();if(!$('connection').value||!$('bucket').value||!prefixes.length)throw Error('请先选择连接、桶和目录，或在备份范围中明确选择整个桶');if(!$('backup-destination').value.trim())throw Error('请点击“选择文件夹”选择本机保存目录');$('backup-create').disabled=true;try{const j=await api('backups',{connection_id:$('connection').value,bucket:$('bucket').value,prefixes,destination:$('backup-destination').value.trim()});backupId=j.id;await backupHistory();await backupRefresh();notice('备份任务已创建，文件将保存到：'+j.root)}finally{$('backup-create').disabled=false}});
for(const action of ['pause','resume','cancel'])$('backup-'+action).onclick=safe(async()=>{await api('backups/'+backupId+'/'+action,{});await backupRefresh();await backupHistory()});
$('backup-reload').onclick=safe(async()=>{await backupHistory();await backupRefresh()});$('backup-manifest').onclick=()=>{if(backupId)window.location.href='/api/backups/'+backupId+'/manifest'};
document.addEventListener('input',backupRule);document.addEventListener('change',backupRule);
safe(async()=>{$('backup-destination').value=(await api('backups/defaults')).destination;await backupHistory();backupRule();setInterval(safe(async()=>{if(backupId)await backupRefresh()}),2000)})();

$('backup-choose-folder').onclick=safe(async()=>{
    const button=$('backup-choose-folder');button.disabled=true;button.textContent='等待选择…';
    const oldDisabled=$('backup-create').disabled;$('backup-create').disabled=true;
    $('folder-picker-note').textContent='系统文件夹选择窗口已打开，请在运行本工具的电脑上选择目录或取消。';
    try{
        const result=await api('local/folder-picker',{initial_path:$('backup-destination').value});
        if(!result.cancelled){$('backup-destination').value=result.path;$('folder-picker-note').textContent='已选择：'+result.path;}
        else $('folder-picker-note').textContent='已取消选择，保存目录保持不变。';
    }catch(error){$('folder-picker-note').textContent=error.message;throw error;}
    finally{button.disabled=false;button.textContent='选择文件夹';$('backup-create').disabled=oldDisabled;}
});

let restoreId=null,restoreCfg=null,restoreStatus='',restoreBusy=false,restoreOverwriteCount=0,pendingOverwrite=null;
const restoreLabels={preparing:'校验及准备计划',planned:'计划就绪，等待确认',running:'恢复中',paused:'已暂停',failed:'失败',completed:'已完成',completed_with_errors:'部分失败',cancelled:'已取消'};
const restoreItemLabels={pending:'将恢复',skipped_exists:'跳过同名对象',skipped_changed:'目标变化，已跳过',done:'已恢复',failed:'恢复失败'};
function restoreConnections(rows){const selected=$('restore-connection').value;$('restore-connection').replaceChildren(new Option('选择真实目标连接',''));for(const r of rows.filter(x=>!x.demo))$('restore-connection').add(new Option(r.name,r.id));if([...$('restore-connection').options].some(x=>x.value===selected))$('restore-connection').value=selected;}
async function restoreBuckets(){const id=$('restore-connection').value;$('restore-bucket').replaceChildren(new Option('选择目标桶',''));if(id){const rows=await api('connections/'+id+'/buckets');if(id!==$('restore-connection').value)return;for(const b of rows)$('restore-bucket').add(new Option(b,b));}restoreInvalidate();}
function restoreMatches(){let prefix=$('restore-prefix').value;if(prefix&&!prefix.endsWith('/'))prefix+='/';return restoreCfg&&restoreCfg.source_directory===$('restore-source').value&&restoreCfg.connection_id===$('restore-connection').value&&restoreCfg.bucket===$('restore-bucket').value&&restoreCfg.target_prefix===prefix&&(restoreCfg.existing_policy||'skip')===$('restore-policy').value;}
function restoreInvalidate(){pendingOverwrite=null;if($('overwrite-dialog').open)$('overwrite-dialog').close();$('restore-confirm').checked=false;$('restore-execute').disabled=true;}
function restoreExecuteState(){$('restore-execute').disabled=restoreStatus!=='planned'||!restoreMatches()||!$('restore-confirm').checked;}
async function restoreHistory(){const rows=await api('restores');$('restore-history').replaceChildren();for(const r of rows){let b=document.createElement('button');b.textContent=time(r.created)+' → '+r.config.bucket+' · '+(restoreLabels[r.status]||r.status);b.onclick=safe(async()=>{restoreId=r.id;restoreInvalidate();const cfg=r.config;$('restore-source').value=cfg.source_directory;$('restore-connection').value=cfg.connection_id;await restoreBuckets();$('restore-bucket').value=cfg.bucket;$('restore-prefix').value=cfg.target_prefix;$('restore-policy').value=cfg.existing_policy||'skip';await restoreRefresh()});$('restore-history').append(b);}}
async function restoreRefresh(){if(!restoreId||restoreBusy)return;restoreBusy=true;try{const id=restoreId,j=await api('restores/'+id);if(id!==restoreId)return;const changed=restoreStatus!==j.status;restoreStatus=j.status;restoreCfg=j.config;restoreOverwriteCount=j.overwrite_count||0;if(changed)await restoreHistory();$('restore-stats').replaceChildren();for(const [value,label] of [[restoreLabels[j.status]||j.status,j.phase==='planning'?'校验阶段，不上传':'执行阶段'],[j.total+' 个 / '+bytes(j.bytes),'冻结计划对象 / 容量'],[j.done+' / '+j.skipped,'已恢复 / 已跳过'],[j.failed,'失败项']]){const div=document.createElement('div');div.textContent=value;let span=document.createElement('span');span.textContent=label;div.append(span);$('restore-stats').append(div);}$('restore-info').textContent='备份：'+j.config.source_directory+'；目标桶：'+j.config.bucket+'；附加目录：'+(j.config.target_prefix||'无（原始路径）')+'。'+(j.error||(j.config.existing_policy==='overwrite'?'覆盖模式：计划覆盖 '+restoreOverwriteCount+' 项；目标变化会跳过。':'跳过模式：同名对象保留，不覆盖。'))+(j.incomplete_uploads?' 未完成分片：'+j.incomplete_uploads+'。':'')+(j.worker_active?' 正在处理，请稍候。':'');$('restore-confirm').disabled=j.status!=='planned';$('restore-confirm-label').textContent='我已核对计划，确认向目标桶 '+j.config.bucket+' 执行恢复（计划 '+j.total+' 项，计划覆盖 '+restoreOverwriteCount+' 项，当前跳过 '+j.skipped+' 项）';restoreExecuteState();$('restore-pause').disabled=!['preparing','running'].includes(j.status);$('restore-resume').disabled=!['paused','failed','completed_with_errors'].includes(j.status)||j.worker_active;$('restore-cancel').disabled=!['preparing','planned','running','paused','failed','completed_with_errors'].includes(j.status);$('restore-report').disabled=false;$('restore-items').replaceChildren();for(const o of j.items){let tr=document.createElement('tr');for(const text of [o.key,o.target_key,bytes(o.size),(o.status==='pending'&&o.action==='overwrite'?'将覆盖同名对象':restoreItemLabels[o.status]||o.status)+(o.error?'：'+o.error:'')]){let td=document.createElement('td');td.textContent=text;tr.append(td);}$('restore-items').append(tr);}if(!j.items.length){let tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=4;td.textContent='暂无对象；请等待校验，或检查任务错误信息';tr.append(td);$('restore-items').append(tr);}}finally{restoreBusy=false;}}
$('restore-choose').onclick=safe(async()=>{const b=$('restore-choose');b.disabled=true;b.textContent='等待选择…';restoreInvalidate();try{const r=await api('local/folder-picker',{initial_path:$('restore-source').value||$('backup-destination').value});if(!r.cancelled){$('restore-source').value=r.path;notice('已选择备份文件夹；请核对目标连接和桶后生成计划');}}finally{b.disabled=false;b.textContent='选择备份文件夹';}});
$('restore-connection').onchange=safe(restoreBuckets);$('restore-bucket').onchange=restoreInvalidate;$('restore-prefix').oninput=restoreInvalidate;$('restore-policy').onchange=restoreInvalidate;$('restore-confirm').onchange=restoreExecuteState;
$('restore-plan').onclick=safe(async()=>{const source=$('restore-source').value,cid=$('restore-connection').value,bucket=$('restore-bucket').value;if(!source||!cid||!bucket)throw Error('请选择完整备份文件夹、真实目标连接和目标桶');$('restore-plan').disabled=true;restoreInvalidate();try{const j=await api('restores',{source_directory:source,connection_id:cid,bucket,target_prefix:$('restore-prefix').value,existing_policy:$('restore-policy').value});restoreId=j.id;restoreStatus='';await restoreHistory();await restoreRefresh();notice('正在校验备份并准备恢复计划，此阶段不会上传文件');}finally{$('restore-plan').disabled=false;}});
async function startRestore(overwriteConfirmed=false){
    if(!restoreMatches()||!$('restore-confirm').checked||restoreStatus!=='planned')throw Error('请核对当前恢复计划和目标桶，并勾选确认');
    const overwrite=restoreCfg.existing_policy==='overwrite';
    if(overwrite&&!overwriteConfirmed)throw Error('覆盖模式需要再次确认');
    $('restore-execute').disabled=true;$('overwrite-proceed').disabled=true;
    try{await api('restores/'+restoreId+'/execute',{confirm_bucket:restoreCfg.bucket,confirm_overwrite:overwriteConfirmed,overwrite_bucket:overwriteConfirmed?restoreCfg.bucket:''});restoreInvalidate();await restoreRefresh();notice('恢复已启动；取消不会撤销已完成的上传或覆盖');}
    finally{$('overwrite-proceed').disabled=false;restoreExecuteState();}
}
$('restore-execute').onclick=safe(async()=>{
    if(!restoreMatches()||!$('restore-confirm').checked||restoreStatus!=='planned')throw Error('请核对当前恢复计划和目标桶，并勾选确认');
    if(restoreCfg.existing_policy==='overwrite'){
        pendingOverwrite=restoreId;
        $('overwrite-message').textContent='目标桶：'+restoreCfg.bucket+'；附加目录：'+(restoreCfg.target_prefix||'无')+'。本次计划将覆盖 '+restoreOverwriteCount+' 个同名对象，并恢复其他缺失对象。是否继续？';
        $('overwrite-dialog').showModal();return;
    }
    await startRestore(false);
});
$('overwrite-cancel').onclick=()=>{pendingOverwrite=null;$('overwrite-dialog').close();};
$('overwrite-dialog').addEventListener('cancel',()=>{pendingOverwrite=null;});
$('overwrite-proceed').onclick=safe(async()=>{if(pendingOverwrite!==restoreId)throw Error('恢复计划已变化，请重新确认');await startRestore(true);});

for(const action of ['pause','resume','cancel'])$('restore-'+action).onclick=safe(async()=>{await api('restores/'+restoreId+'/'+action,{});await restoreRefresh();await restoreHistory();});$('restore-report').onclick=()=>{if(restoreId)window.location.href='/api/restores/'+restoreId+'/report'};
safe(async()=>{await restoreHistory();setInterval(safe(async()=>{if(restoreId)await restoreRefresh();}),2000);})();

const viewDetails={
    files:{title:'了解你的每一份文件',description:'盘点存储，发现大文件，让管理有据可依。',eyebrow:'STORAGE WORKSPACE',label:'文件管理'},
    operations:{title:'管理文件与目录',description:'上传文件、创建目录，核对计划后复制、移动或重命名。',eyebrow:'FILE OPERATIONS',label:'文件操作'},
    cleanup:{title:'备份后安全清理',description:'核对文件、备份内容，再确认删除云端对象。',eyebrow:'CLEANUP WORKSPACE',label:'安全清理'},
    access:{title:'访问分析与人工保护',description:'汇总访问证据，识别低访问候选，保护需要保留的文件。',eyebrow:'ACCESS WORKSPACE',label:'访问分析'},
    backup:{title:'整桶与文件夹备份',description:'将云端文件保存到本地，查看进度并随时暂停、继续。',eyebrow:'BACKUP WORKSPACE',label:'备份'},
    restore:{title:'从本地备份恢复文件',description:'选择备份和目标桶，核对恢复计划后执行。',eyebrow:'RESTORE WORKSPACE',label:'恢复'}
};
function showView(focus=false){
    const requested=location.hash.slice(1),view=Object.hasOwn(viewDetails,requested)?requested:'files',details=viewDetails[view];
    $('files-view').hidden=view!=='files';$('backup-panel').hidden=view!=='backup';$('restore-panel').hidden=view!=='restore';$('access-panel').hidden=view!=='access';$('cleanup-panel').hidden=view!=='cleanup';$('operations-panel').hidden=view!=='operations';
    $('account-sidebar').hidden=['restore','access','cleanup','operations'].includes(view);$('page-layout').classList.toggle('single-view',['restore','access','cleanup','operations'].includes(view));
    $('scan-history-card').hidden=view!=='files';$('scan-all-field').hidden=view!=='files';$('scan-recursive-field').hidden=view!=='files';$('demo').hidden=view!=='files';
    $('page-title').textContent=details.title;$('page-description').textContent=details.description;$('page-eyebrow').textContent=details.eyebrow;
    document.title=details.label+' · R2 文件管家';
    for(const link of document.querySelectorAll('.app-toolbar [data-view]')){if(link.dataset.view===view)link.setAttribute('aria-current','page');else link.removeAttribute('aria-current');}
    if($('detail').open)$('detail').close();
    if($('overwrite-dialog').open){pendingOverwrite=null;$('overwrite-dialog').close();}
    window.scrollTo(0,0);if(focus)$('page-title').focus({preventScroll:true});
}
window.addEventListener('hashchange',()=>showView(true));showView();

$('queue-cleanup').onclick=safe(()=>queueCleanup(job,[...selected.keys()]));

for(const action of ['copy','move','rename'])$('files-'+action).onclick=safe(()=>queueFileOperation(action,job,[...selected.keys()]));
