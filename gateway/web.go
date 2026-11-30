package main

// 网关监视页(单文件,每秒拉一次 /api/state)
const page = `<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<title>窄带链路网关 · 分片重组监视</title>
<style>
  * { box-sizing: border-box; }
  body { background:#0d1117; color:#c9d1d9; font:14px/1.5 -apple-system,"PingFang SC",monospace; margin:0; padding:16px 24px; }
  h1 { font-size:20px; color:#58a6ff; margin:4px 0 12px; }
  h2 { font-size:15px; color:#8b949e; margin:0 0 8px; font-weight:600; }
  .row { display:flex; gap:12px; flex-wrap:wrap; }
  .card { background:#161b22; border:1px solid #30363d; border-radius:8px; padding:12px 16px; margin-bottom:12px; flex:1; min-width:280px; }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th { text-align:left; color:#8b949e; font-weight:600; border-bottom:1px solid #30363d; padding:4px 8px 4px 0; }
  td { padding:4px 8px 4px 0; border-bottom:1px solid #21262d; vertical-align:top; }
  .bar { height:14px; background:#21262d; border-radius:7px; overflow:hidden; margin:6px 0; }
  .bar > div { height:100%; background:linear-gradient(90deg,#1f6feb,#58a6ff); transition:width .5s; }
  .bar.hot > div { background:linear-gradient(90deg,#da3633,#f85149); }
  .ok { color:#3fb950; } .bad { color:#f85149; } .warn { color:#d29922; }
  .mono { font-family:ui-monospace,Menlo,monospace; font-size:12px; }
  .trace { display:flex; height:16px; border-radius:4px; overflow:hidden; margin:4px 0; background:#21262d; }
  .trace > div { height:100%; border-right:1px solid #0d1117; }
  .legend { font-size:11px; color:#8b949e; }
  .pill { display:inline-block; padding:0 6px; border-radius:8px; font-size:11px; margin-right:4px; }
  .pill.drop { background:#3d1f23; color:#f85149; }
  .pill.timeout { background:#3d2e1a; color:#d29922; }
  .pill.evict { background:#2d1f3d; color:#bc8cff; }
  .pill.complete { background:#1a3d24; color:#3fb950; }
  .pill.alert { background:#3d2e1a; color:#d29922; }
  .src { display:flex; justify-content:space-between; font-size:12px; }
  .srcbar { height:6px; background:#21262d; border-radius:3px; overflow:hidden; margin:2px 0 6px; }
  .srcbar > div { height:100%; background:#bc8cff; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:8px; }
  .num { font-size:22px; font-weight:700; color:#e6edf3; }
  .lbl { font-size:11px; color:#8b949e; }
  #mislog { color:#f85149; font-size:12px; margin-top:6px; }
</style>
</head>
<body>
<h1>🛰️ 科考站窄带链路网关 · 分片重组监视 <span id="now" class="legend"></span></h1>

<div class="row">
  <div class="card">
    <h2>重组内存</h2>
    <div class="bar" id="membar"><div></div></div>
    <div class="legend" id="memtxt"></div>
    <div style="margin-top:8px" id="persrc"></div>
  </div>
  <div class="card">
    <h2>累计统计</h2>
    <div class="grid" id="stats"></div>
  </div>
  <div class="card">
    <h2>主机逐字节核对(网关拼的 vs 主机自己拼的)</h2>
    <div class="grid" id="verify"></div>
    <div id="mislog"></div>
  </div>
</div>

<div class="card">
  <h2>正在拼的分片组(每组占多少内存 / 还差哪些字节 / 超时倒计时)</h2>
  <table id="dgrams"><thead><tr>
    <th>分片组</th><th>进度</th><th>已覆盖区间</th><th>分片数</th><th>内存</th><th>剩余超时</th>
  </tr></thead><tbody></tbody></table>
</div>

<div class="card">
  <h2>最近拼好的包(每一段是谁贡献的)</h2>
  <div id="done"></div>
</div>

<div class="row">
  <div class="card">
    <h2>⚠️ 重叠区内容不一致告警</h2>
    <table id="alerts"><tbody></tbody></table>
  </div>
  <div class="card">
    <h2>事件流(丢弃 / 超时 / 驱逐 / 放行)</h2>
    <table id="events"><tbody></tbody></table>
  </div>
</div>

<script>
const pal = ['#4fc3f7','#aed581','#ffb74d','#f06292','#ba68c8','#4db6ac','#fff176','#a1887f','#90a4ae','#e6ee9b'];
const reasonText = {
  'timeout':'重组超时,凑不齐被丢弃',
  'evicted-memory':'内存紧张被驱逐(挑最占内存来源的最老组)',
  'oversize':'拼起来超过数据报最大长度',
  'first-fragment-too-short':'首部分片装不下上层协议头',
  'overlap-content-mismatch':'重叠区内容不一致(严格模式整包丢)',
  'malformed-fragment':'畸形分片:非末尾片长度不是8的倍数',
  'fragment-beyond-total':'分片超出已知总长',
  'conflicting-total':'末尾分片总长互相矛盾',
  'memory-cap-exceeded':'超过内存上限无法收留'
};
const fmtB = n => n > 1024 ? (n/1024).toFixed(1)+'K' : n+'';
const esc = s => String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));

async function tick() {
  let s;
  try { s = await (await fetch('/api/state')).json(); } catch(e) { return; }
  document.getElementById('now').textContent = s.now;

  // 内存
  const pct = s.memCap ? (100*s.memUsed/s.memCap) : 0;
  const bar = document.getElementById('membar');
  bar.className = 'bar' + (pct > 80 ? ' hot' : '');
  bar.firstElementChild.style.width = pct + '%';
  document.getElementById('memtxt').textContent =
    '当前 ' + fmtB(s.memUsed) + ' / 上限 ' + fmtB(s.memCap) + ' 字节 · 峰值 ' + fmtB(s.memPeak);
  let ps = '';
  const srcs = Object.entries(s.perSrc || {}).sort((a,b)=>b[1]-a[1]);
  for (const [src, m] of srcs) {
    const w = s.memCap ? (100*m/s.memCap) : 0;
    ps += '<div class="src"><span class="mono">'+esc(src)+'</span><span>'+fmtB(m)+'</span></div>' +
          '<div class="srcbar"><div style="width:'+w+'%"></div></div>';
  }
  document.getElementById('persrc').innerHTML = ps || '<span class="legend">暂无在拼的分片</span>';

  // 统计
  const st = s.stats || {};
  const dropped = Object.entries(st.dropped||{}).map(([r,n])=>'<div><div class="num bad">'+n+'</div><div class="lbl">'+(reasonText[r]||r)+'</div></div>').join('');
  document.getElementById('stats').innerHTML =
    '<div><div class="num ok">'+st.completed+'</div><div class="lbl">拼好放行</div></div>' +
    '<div><div class="num">'+st.fragmentsIn+'</div><div class="lbl">收到分片</div></div>' +
    '<div><div class="num warn">'+st.fragsDropped+'</div><div class="lbl">单片丢弃</div></div>' + dropped;

  // 核对
  const v = s.verify || {};
  document.getElementById('verify').innerHTML =
    '<div><div class="num ok">'+v.ok+'</div><div class="lbl">逐字节一致</div></div>' +
    '<div><div class="num '+(v.mismatch?'bad':'')+'">'+v.mismatch+'</div><div class="lbl">不一致(应为0)</div></div>' +
    '<div><div class="num warn">'+v.missed+'</div><div class="lbl">网关未放行</div></div>';
  document.getElementById('mislog').innerHTML = (v.log||[]).map(esc).join('<br>');

  // 在拼的组
  const dg = document.querySelector('#dgrams tbody');
  if (!s.dgrams || !s.dgrams.length) {
    dg.innerHTML = '<tr><td colspan="6" class="legend">当前没有在拼的分片组</td></tr>';
  } else {
    dg.innerHTML = s.dgrams.map(d => {
      const prog = d.totalKnown ? Math.round(100*d.received/d.total)+'% ('+d.received+'/'+d.total+')'
                                : d.received+' 字节(总长未知)';
      const ranges = (d.ranges||[]).map(r=>'['+r[0]+','+r[1]+')').join(' ');
      const left = d.leftMs > 0 ? (d.leftMs/1000).toFixed(1)+'s' : '马上超时';
      return '<tr><td class="mono">'+esc(d.key)+'</td><td>'+prog+'</td>' +
             '<td class="mono" style="font-size:11px">'+esc(ranges)+'</td>' +
             '<td>'+d.frags+'</td><td>'+fmtB(d.mem)+'</td><td>'+left+'</td></tr>';
    }).join('');
  }

  // 最近拼好的包
  const done = document.getElementById('done');
  if (!s.completed || !s.completed.length) {
    done.innerHTML = '<span class="legend">还没有拼好的包</span>';
  } else {
    done.innerHTML = s.completed.slice().reverse().map(c => {
      const segs = (c.trace||[]).map(t => {
        const w = 100*(t.end-t.start)/c.size;
        return '<div style="width:'+w+'%;background:'+pal[t.frag%pal.length]+'" title="分片#'+t.frag+' ['+t.start+','+t.end+')"></div>';
      }).join('');
      const legend = (c.trace||[]).map(t=>'<span style="color:'+pal[t.frag%pal.length]+'">■</span>#'+t.frag).join(' ');
      return '<div style="margin-bottom:10px"><div class="mono" style="font-size:12px">'+esc(c.key)+
             ' · '+c.size+'字节 · '+c.frags+'片' +
             (c.mismatch ? ' · <span class="warn">⚠ 曾有重叠内容不一致</span>' : '') +
             '</div><div class="trace">'+segs+'</div><div class="legend">'+legend+'</div></div>';
    }).join('');
  }

  // 告警
  document.querySelector('#alerts tbody').innerHTML = (s.alerts||[]).map(a =>
    '<tr><td class="mono">'+a.time.slice(11,19)+'</td><td class="mono">'+esc(a.key)+'</td><td>'+esc(a.detail)+'</td></tr>'
  ).join('') || '<tr><td class="legend">暂无告警</td></tr>';

  // 事件
  document.querySelector('#events tbody').innerHTML = (s.events||[]).map(e =>
    '<tr><td><span class="pill '+e.kind+'">'+e.kind+'</span></td>' +
    '<td class="mono">'+e.time.slice(11,19)+'</td><td class="mono" style="font-size:11px">'+esc(e.key)+'</td>' +
    '<td style="font-size:12px">'+esc(e.reason ? (reasonText[e.reason]||e.detail) : e.detail)+'</td></tr>'
  ).join('');
}
setInterval(tick, 1000);
tick();
</script>
</body>
</html>`
