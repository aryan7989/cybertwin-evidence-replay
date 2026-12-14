const $ = (selector) => document.querySelector(selector);
const NS = 'http://www.w3.org/2000/svg';
const typeColor = { PROCESS: '#a168f5', FILE: '#efbd57', NETFLOW: '#2fc7c2' };
const typeX = { FILE: 190, PROCESS: 500, NETFLOW: 810 };
let appData = null;
let selectedEvent = null;
let currentTab = 'graph';
let currentCheckpoint = null;
let toastTimer = null;
let currentCaseId = 'optc-h201';
const mappingFields = [['timestamp','Timestamp'],['subject_id','Source entity'],['relation','Action / relationship'],['object_id','Target entity'],['subject_type','Source type (optional)'],['object_type','Target type (optional)'],['event_type','Event type (optional)'],['host_id','Host ID (optional)'],['hostname','Hostname (optional)']];

function fmt(value) { return Number(value || 0).toLocaleString('en-US'); }
function shortId(value, n = 9) { return value && value.length > n ? `${value.slice(0, n)}…` : value; }
function escapeText(value) { return String(value ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function showToast(message) {
  const el = $('#toast'); el.textContent = message; el.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove('show'), 2400);
}

async function api(path) {
  const response = await fetch(path, { headers: { Accept: 'application/json' } });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json();
}

function setLoading(message) {
  $('#findingsList').innerHTML = `<div class="empty-state">${escapeText(message)}</div>`;
  $('#eventDetails').innerHTML = `<p class="muted">${escapeText(message)}</p>`;
}

function renderOverview() {
  const state = appData.state;
  $('#eventsStat').textContent = fmt(state.observation_count);
  $('#entitiesStat').textContent = fmt(state.entities);
  $('#linksStat').textContent = fmt(state.relationship_count);
  $('#findingsStat').textContent = fmt(appData.candidates.length);
  $('#sourceStat').textContent = fmt(appData.sources.length);
  $('#snapshotsStat').textContent = fmt(appData.checkpoint_count);
  $('#evidenceCount').textContent = fmt(appData.sources.length);
  $('#findingCountPill').textContent = fmt(appData.candidates.length);
  const evidenceOnly = appData.metrics.scoring_mode === 'evidence replay only';
  $('#timelineCandidateCount').textContent = `${fmt(appData.timeline.length)} ${evidenceOnly ? 'chronological observations' : 'ranked observations'}`;
  document.querySelector('.findings-panel .panel-kicker').textContent = evidenceOnly ? 'OBSERVED EVENTS' : 'FINDINGS FOR REVIEW';
  document.querySelector('.findings-panel .muted').textContent = evidenceOnly ? 'Chronological evidence sample · no anomaly ranking without a baseline.' : 'Model-ranked hypotheses · each links to an observed event.';
  document.querySelector('.timeline-summary span').textContent = evidenceOnly ? 'CHRONOLOGICAL EVENT REPLAY · UTC' : 'SEP 23, 2019 · UTC';
  document.querySelector('.timeline-summary span:last-child').textContent = evidenceOnly ? 'Dots show observations from the replay, with no anomaly verdict.' : 'Dots are model-ranked observations, not confirmed incidents.';
  const scores = appData.metrics.node_metrics_shrunk_mean_incident_edge_score;
  $('#aucMetric').textContent = scores ? scores.roc_auc.toFixed(3) : 'N/A';
  $('#apMetric').textContent = scores ? `${(scores.average_precision * 100).toFixed(2)}%` : 'N/A';
  $('#prevalenceMetric').textContent = scores ? `${(scores.prevalence * 100).toFixed(2)}%` : 'N/A';
  document.querySelector('.metric-panel .panel-kicker').textContent = scores ? 'BASELINE PERFORMANCE' : 'NO EVALUATION METRICS';
  $('.metric-note').textContent = scores ? 'Held-out labels are evaluation-only. These aggregate metrics are not per-event confidence.' : (appData.metrics.note || 'No evaluation labels supplied; these results are not validated attack verdicts.');
  $('#sourceList').innerHTML = appData.sources.map((source) => {
    const extension = source.path.split('.').pop().toUpperCase().slice(0, 3);
    return `<div class="source-item"><span class="file-icon">${escapeText(extension)}</span><div class="source-copy"><b title="${escapeText(source.path)}">${escapeText(source.path)}</b><small>${escapeText(source.integrity)} · SHA-256 ${escapeText(source.sha256.slice(0, 12))}…</small></div><button class="hash-button" data-copy-hash="${escapeText(source.sha256)}" title="Copy local fingerprint">⧉</button></div>`;
  }).join('');
  $('#sourceList').querySelectorAll('[data-copy-hash]').forEach((button) => button.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(button.dataset.copyHash); showToast('Local fingerprint copied'); }
    catch { showToast('Clipboard access is unavailable in this browser'); }
  }));
}

function renderFindings(query = '') {
  const needle = query.trim().toLowerCase();
  const rows = appData.candidates.filter((item) => !needle || [item.event_uuid, item.src_node, item.dst_node, item.operation].some((v) => String(v).toLowerCase().includes(needle)));
  const visible = rows.slice(0, 250);
  $('#findingsList').innerHTML = visible.length ? visible.map((item) => `
    <button class="finding ${selectedEvent?.event_uuid === item.event_uuid ? 'selected' : ''}" data-event="${item.event_uuid}">
      <div class="finding-top"><span class="finding-rank">${item.anomaly_score == null ? 'OBSERVATION' : `RANK #${String(item.rank).padStart(4, '0')}`}</span><span class="finding-score">${item.anomaly_score == null ? 'NO SCORE' : item.anomaly_score.toFixed(3)}</span></div>
      <div class="finding-title">${escapeText(item.operation)} · ${escapeText(item.src_type)} → ${escapeText(item.dst_type)}</div>
      <div class="finding-rel">${escapeText(shortId(item.src_node))} <span aria-hidden="true">→</span> ${escapeText(shortId(item.dst_node))}</div>
      <span class="finding-id">${escapeText(item.timestamp_utc)} · ${escapeText(shortId(item.event_uuid, 15))}</span>
      <span class="review-tag">${item.anomaly_score == null ? 'OBSERVED · EVIDENCE ONLY' : 'UNCONFIRMED · DERIVED'}</span>
    </button>`).join('') : '<div class="empty-state">No ranked review items match that search.</div>';
  $('#listFoot').textContent = appData.metrics.scoring_mode === 'evidence replay only' ? `${fmt(rows.length)} chronological observations · no anomaly verdict without a baseline` : (rows.length > visible.length ? `Showing ${fmt(visible.length)} of ${fmt(rows.length)} matches · labels excluded` : `${fmt(rows.length)} ranked items`);
  $('#findingsList').querySelectorAll('[data-event]').forEach((button) => button.addEventListener('click', () => selectEvent(button.dataset.event)));
}

function currentStateForSelection() {
  if (currentCheckpoint) return currentCheckpoint;
  const moment = $('#stateMoment').value;
  if (moment === 'latest' || !selectedEvent?.transition) return appData.state;
  return moment === 'prior' ? selectedEvent.transition.prior : selectedEvent.transition.resulting;
}

function renderState(state = currentStateForSelection()) {
  const latest = state === appData.state;
  const selectedMoment = $('#stateMoment').value;
  $('#stateVersion').textContent = `v${fmt(state.version)}`;
  $('#componentGrid').innerHTML = [
    ['A','Entities',fmt(state.entities)],['E','Evidence',fmt(state.evidence_count)],['R','Relations',fmt(state.relationship_count)],
    ['P','Physical','not in data'],['T','CTI','not enriched'],['H','Hypotheses',fmt(state.hypotheses)],
    ['C','Confidence','5 unknown'],['V','Version',fmt(state.version)],['U','Actions','none'],
  ].map(([key,label,value]) => `<div class="component" title="${key}: ${label}"><b>${key}</b><span>${value}</span></div>`).join('');
  $('#confidenceFields').innerHTML = Object.entries(state.confidence || {}).map(([key,value]) => `<span class="confidence-field">${key} <b>${value == null ? 'unknown' : escapeText(value)}</b></span>`).join('');
  $('#stateDescription').textContent = latest ? 'Latest replay state · evidence and relationships include all observations.' : `Replay state after ${fmt(state.observation_count)} observations · deterministic checkpoint or selected event.`;
  $('#stateBanner').classList.toggle('hidden', latest);
  if (!latest) {
    const label = currentCheckpoint ? `Checkpoint at ${fmt(state.observation_count)} observations` : selectedMoment === 'prior' ? 'State immediately before selected evidence' : 'State immediately after selected evidence';
    $('#stateBanner b').textContent = label;
    $('#stateBanner small').textContent = `Version ${fmt(state.version)} · state hash ${state.state_hash_sha256.slice(0, 16)}…`;
  }
}

function svgEl(tag, attrs = {}, text = '') {
  const el = document.createElementNS(NS, tag);
  for (const [key,value] of Object.entries(attrs)) el.setAttribute(key, String(value));
  if (text) el.textContent = text;
  return el;
}

function renderGraph() {
  const svg = $('#relationshipGraph'); svg.replaceChildren();
  const defs = svgEl('defs');
  const marker = svgEl('marker',{id:'arrow',viewBox:'0 0 10 10',refX:'8',refY:'5',markerWidth:'5',markerHeight:'5',orient:'auto-start-reverse'});
  marker.appendChild(svgEl('path',{d:'M 0 0 L 10 5 L 0 10 z',fill:'#9fb4d2'})); defs.appendChild(marker); svg.appendChild(defs);
  // Keep the graph legible: the findings list contains all 2,000; this canvas
  // focuses on the top 12 edges plus the currently selected event.
  const top = appData.candidates.slice(0, 12);
  if (selectedEvent && !top.some((row) => row.event_uuid === selectedEvent.event_uuid)) top.push(selectedEvent);
  const nodes = new Map();
  top.forEach((edge) => {
    if (!nodes.has(edge.src_node)) nodes.set(edge.src_node,{id:edge.src_node,type:edge.src_type,events:[]});
    if (!nodes.has(edge.dst_node)) nodes.set(edge.dst_node,{id:edge.dst_node,type:edge.dst_type,events:[]});
    nodes.get(edge.src_node).events.push(edge); nodes.get(edge.dst_node).events.push(edge);
  });
  const groups = { FILE:[], PROCESS:[], NETFLOW:[] };
  for (const node of nodes.values()) (groups[node.type] || groups.NETFLOW).push(node);
  Object.values(groups).forEach((group) => group.sort((a,b) => a.id.localeCompare(b.id)));
  const points = new Map();
  const populatedTypes=Object.values(groups).filter((group)=>group.length).length;
  for (const [type,group] of Object.entries(groups)) group.forEach((node,index) => {
    if(populatedTypes===1){
      const angle=(-Math.PI/2)+(index*2*Math.PI/group.length);
      points.set(node.id,{x:500+Math.cos(angle)*190,y:285+Math.sin(angle)*190,node});
    } else {
      const y = group.length === 1 ? 282 : 55 + index * (455 / Math.max(1, group.length - 1));
      points.set(node.id,{x:typeX[type] || typeX.NETFLOW,y,node});
    }
  });
  for (const edge of top) {
    const a=points.get(edge.src_node), b=points.get(edge.dst_node); if(!a||!b) continue;
    const chosen=selectedEvent?.event_uuid===edge.event_uuid;
    let d;
    if(edge.src_node===edge.dst_node){
      const ux=(a.x-500)/190,uy=(a.y-285)/190,px=-uy,py=ux;
      d=`M ${a.x+px*7} ${a.y+py*7} C ${a.x+ux*48+px*27} ${a.y+uy*48+py*27}, ${a.x+ux*48-px*27} ${a.y+uy*48-py*27}, ${a.x-px*7} ${a.y-py*7}`;
    }
    else { const mid=(a.x+b.x)/2; d=`M ${a.x} ${a.y} Q ${mid} ${(a.y+b.y)/2-((a.x<b.x)?26:-26)} ${b.x} ${b.y}`; }
    const path=svgEl('path',{d,class:`edge-path ${chosen?'selected':''}`,'marker-end':'url(#arrow)'});
    const title=svgEl('title',{},`${edge.operation} · ${edge.timestamp_utc} · candidate #${edge.rank}`); path.appendChild(title); svg.appendChild(path);
    if(chosen){const tx=(a.x+b.x)/2,ty=(a.y+b.y)/2-21;svg.appendChild(svgEl('text',{x:tx,y:ty,class:'edge-label','text-anchor':'middle'},edge.operation));}
  }
  for (const [id,point] of points) {
    const group=svgEl('g',{class:'node-group',tabindex:'0',role:'button','aria-label':`${point.node.type} ${id}`});
    const color=typeColor[point.node.type]||'#8095b3';
    if(point.node.events.some((edge)=>edge.event_uuid===selectedEvent?.event_uuid)) group.appendChild(svgEl('circle',{cx:point.x,cy:point.y,r:21,class:'node-ring'}));
    group.appendChild(svgEl('circle',{cx:point.x,cy:point.y,r:14,fill:`${color}24`,stroke:color,class:'node-circle'}));
    group.appendChild(svgEl('circle',{cx:point.x,cy:point.y,r:4.5,fill:color,stroke:'none'}));
    group.appendChild(svgEl('text',{x:point.x,y:point.y+31,class:'node-label'},shortId(id,13)));
    group.appendChild(svgEl('text',{x:point.x,y:point.y+43,class:'node-type'},point.node.type));
    const title=svgEl('title',{},`${point.node.type} · ${id} · ${point.node.events.length} ranked event references`); group.appendChild(title);
    const first=point.node.events.find((edge)=>edge.event_uuid===selectedEvent?.event_uuid)||point.node.events[0];
    group.addEventListener('click',()=>selectEvent(first.event_uuid));
    group.addEventListener('keydown',(event)=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();selectEvent(first.event_uuid);}});
    svg.appendChild(group);
  }
}

function renderTimeline() {
  const axis=$('#timelineAxis'); axis.replaceChildren();
  const hours=[0,4,8,12,16,20,24];
  hours.forEach((hour)=>axis.appendChild(Object.assign(document.createElement('span'),{className:'hour-tick',textContent:`${String(hour).padStart(2,'0')}:00`,style:`left:${hour/24*100}%`})));
  const events=appData.timeline;
  events.forEach((item,index)=>{
    const time=new Date(item.timestamp_utc); const fraction=(time.getUTCHours()+time.getUTCMinutes()/60+time.getUTCSeconds()/3600)/24;
    const dot=document.createElement('button'); dot.type='button'; dot.className=`timeline-dot ${selectedEvent?.event_uuid===item.event_uuid?'selected':''}`;
    dot.style.left=`${Math.max(0,Math.min(99.5,fraction*100))}%`; dot.style.bottom=`${14+((index*47)%134)}px`;
    dot.title=`${item.timestamp_utc} · ${item.operation}${item.anomaly_score == null ? ' · evidence only' : ` · score ${item.anomaly_score.toFixed(3)}`}`;
    dot.addEventListener('click',()=>selectEvent(item.event_uuid)); axis.appendChild(dot);
  });
  const chips=events.filter((item,index)=>index%Math.max(1,Math.floor(events.length/32))===0).slice(0,32);
  $('#timelineList').innerHTML=chips.map((item)=>`<button class="timeline-chip ${selectedEvent?.event_uuid===item.event_uuid?'selected':''}" data-event="${item.event_uuid}"><b>${escapeText(item.timestamp_utc.slice(11,19))} UTC · #${item.rank}</b><small>${escapeText(item.operation)} · ${item.anomaly_score == null ? 'evidence only' : `score ${item.anomaly_score.toFixed(2)}`}</small></button>`).join('');
  $('#timelineList').querySelectorAll('[data-event]').forEach((button)=>button.addEventListener('click',()=>selectEvent(button.dataset.event)));
}

function renderHistory() {
  const list=$('#checkpointList');
  api(`/api/checkpoints?case_id=${encodeURIComponent(currentCaseId)}`).then((checkpoints)=>{
    const stored=checkpoints.filter((item)=>!item.final).length;
    const lastStored=checkpoints.findLast((item)=>!item.final)?.observation_count||0;
    const finalCount=appData.state.observation_count;
    $('#historyCoverage').textContent=lastStored<finalCount
      ? `${fmt(stored)} stored 100,000-event checkpoints through ${fmt(lastStored)} observations, plus the final state at ${fmt(finalCount)} observations.`
      : `${fmt(stored)} stored checkpoints. Select one to inspect its state summary.`;
    list.innerHTML=checkpoints.map((item,index)=>`<button class="checkpoint ${item.final?'final':''} ${currentCheckpoint?.version===item.state.version?'selected':''}" data-index="${index}"><b>${item.final?'FINAL':`v${fmt(item.state.version)}`}</b><span>${fmt(item.observation_count)} observations</span><small>${item.state.state_hash_sha256.slice(0,12)}…</small></button>`).join('');
    list.querySelectorAll('[data-index]').forEach((button)=>button.addEventListener('click',()=>{
      const selected=checkpoints[Number(button.dataset.index)]; currentCheckpoint=selected.state;
      if(selected.final){currentCheckpoint=null;$('#stateMoment').value='latest';renderState(appData.state);return;}
      $('#stateMoment').value='latest'; renderState(currentCheckpoint); renderHistory();
    }));
  }).catch(()=>{list.innerHTML='<div class="empty-state">Checkpoint history is unavailable.</div>';});
}

function renderEventDetails(candidate, transition) {
  if(!candidate){$('#eventDetails').innerHTML='<p class="muted">Select an event, relationship, or finding to inspect its evidence.</p>';$('#transitionDetails').textContent='Choose an event to view the prior state, evidence event, and resulting state.';return;}
  const evidence=transition?.evidence;
  $('#eventDetails').innerHTML=`<div class="event-title">${escapeText(candidate.operation)} · ${escapeText(candidate.src_type)} → ${escapeText(candidate.dst_type)}</div>
    <div class="event-time">${escapeText(candidate.timestamp_utc)}</div><div class="event-badges"><span class="badge observed">OBSERVED EVIDENCE</span><span class="badge derived">DERIVED SCORE</span><span class="badge unconfirmed">UNCONFIRMED</span></div>
    <div class="detail-grid"><span>Event UUID</span><b class="mono">${escapeText(candidate.event_uuid)}</b><span>Source</span><b class="mono">${escapeText(shortId(candidate.src_node,20))}</b><span>Operation</span><b>${escapeText(candidate.operation)}</b><span>Destination</span><b class="mono">${escapeText(shortId(candidate.dst_node,20))}</b><span>Score</span><b>${candidate.anomaly_score == null ? 'Unavailable · no benign baseline' : `${candidate.anomaly_score.toFixed(5)} · uncalibrated`}</b><span>Evidence ref</span><a class="copy-ref" href="#" id="evidenceRef">${escapeText(evidence?.source_ref||'Transition record unavailable')}</a><span>Fingerprint</span><b class="mono">${escapeText(evidence?.source_sha256?.slice(0,18)||'—')}…</b></div>`;
  $('#evidenceRef').addEventListener('click',(event)=>{event.preventDefault();if(evidence?.source_ref){navigator.clipboard?.writeText(evidence.source_ref).then(()=>showToast('Evidence reference copied')).catch(()=>{});}});
  if(!transition){$('#transitionDetails').innerHTML='<span class="muted">No transition record is available for this finding.</span>';return;}
  const before=transition.prior, after=transition.resulting;
  $('#transitionDetails').innerHTML=`<div class="transition-step"><i class="step-dot"></i><b>S<sub>t</sub> · prior state</b><code>v${fmt(before.version)} · ${before.state_hash_sha256.slice(0,10)}…</code></div>
    <div class="transition-event">e<sub>t</sub> · OBSERVED · ${escapeText(evidence.source_ref)}</div>
    <div class="transition-step"><i class="step-dot"></i><b>Φ · ${escapeText(transition.rule)}</b><code>deterministic</code></div>
    <div class="transition-step"><i class="step-dot"></i><b>S<sub>t+1</sub> · resulting state</b><code>v${fmt(after.version)} · ${after.state_hash_sha256.slice(0,10)}…</code></div>
    <div class="confidence-mini">${Object.entries(after.confidence).map(([key,value])=>`<span>${key}=${value==null?'unknown':escapeText(value)}</span>`).join('')}</div>
    <div class="small muted" style="margin-top:8px">${transition.assessment ? `Model assessment: DERIVED · rank #${transition.assessment.rank} · score ${transition.assessment.score.toFixed(4)} · not a probability.` : 'Evidence replay only · no benign baseline, so no anomaly score or attack verdict.'}</div>`;
}

async function selectEvent(eventId) {
  currentCheckpoint=null;
  try {
    const result=await api(`/api/event/${encodeURIComponent(eventId)}?case_id=${encodeURIComponent(currentCaseId)}`);
    selectedEvent={...result.candidate,transition:result.transition};
    renderFindings($('#findingSearch').value); renderEventDetails(result.candidate,result.transition); renderState();
    renderGraph(); if(currentTab==='timeline') renderTimeline();
  } catch(error){showToast(`Could not load event details: ${error.message}`);}
}

function setTab(tab) {
  currentTab=tab;
  document.querySelectorAll('.tab').forEach((button)=>button.classList.toggle('active',button.dataset.tab===tab));
  $('#graphView').classList.toggle('hidden',tab!=='graph');
  $('#timelineView').classList.toggle('hidden',tab!=='timeline');
  $('#historyView').classList.toggle('hidden',tab!=='history');
  const title={graph:'OBSERVED RELATIONSHIPS',timeline:'HELD-OUT EVENT TIMELINE',history:'TWIN STATE HISTORY'}[tab];
  const subtitle={graph:'Top-ranked event relationships · select a node or finding to inspect provenance',timeline:'A time-ordered view of the model-ranked review set · all dots link to observed events',history:'Recorded states from the deterministic replay · checkpoints preserve the equation-driven state'}[tab];
  $('#vizTitle').textContent=title;$('#vizSubtitle').textContent=subtitle;
  if(tab==='graph')renderGraph();if(tab==='timeline')renderTimeline();if(tab==='history')renderHistory();
}

function wireControls() {
  document.querySelectorAll('.tab').forEach((button)=>button.addEventListener('click',()=>setTab(button.dataset.tab)));
  $('#findingSearch').addEventListener('input',(event)=>renderFindings(event.target.value));
  $('#stateMoment').addEventListener('change',()=>{currentCheckpoint=null;renderState();});
  $('#latestButton').addEventListener('click',()=>{currentCheckpoint=null;$('#stateMoment').value='latest';renderState(appData.state);});
  $('#fitGraph').addEventListener('click',()=>{renderGraph();showToast('Graph fitted to the ranked review set');});
  $('#saveNotes').addEventListener('click',()=>{localStorage.setItem(`cybertwin.${currentCaseId}.notes`,$('#caseNotes').value);showToast('Notes saved on this device');});
  $('#exportButton').addEventListener('click',async()=>{try{const response=await fetch(`/api/export?case_id=${encodeURIComponent(currentCaseId)}`);const blob=await response.blob();const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=`cybertwin-${currentCaseId}-review-report.json`;a.click();URL.revokeObjectURL(url);showToast('Review report exported locally');}catch{showToast('Report export failed');}});
  $('#newCaseButton').addEventListener('click',()=>$('#uploadDialog').showModal());
  $('#closeUpload').addEventListener('click',()=>$('#uploadDialog').close()); $('#cancelUpload').addEventListener('click',()=>$('#uploadDialog').close());
  for (const [containerId,prefix] of [['incidentMapping','incident'],['baselineMapping','baseline']]) {
    $(`#${containerId}`).innerHTML=mappingFields.map(([key,label])=>`<label>${label}<input data-map="${key}" data-group="${prefix}" ${prefix==='incident'&&['timestamp','subject_id','relation','object_id'].includes(key)?'required':''} placeholder="${key==='timestamp'?'event.time':key==='subject_id'?'actor.id':key==='relation'?'event.action':key==='object_id'?'target.id':`optional ${key}`}" /></label>`).join('');
  }
  $('#baselineFiles').addEventListener('change',()=>document.querySelector('.baseline-details').classList.toggle('enabled',Boolean($('#baselineFiles').files.length)));
  $('#caseSelect').addEventListener('change',()=>loadCase($('#caseSelect').value)); $('#uploadForm').addEventListener('submit',submitNewCase);
}

function mapping(group) { return Object.fromEntries([...document.querySelectorAll(`[data-group="${group}"]`)].filter(input=>input.value.trim()).map(input=>[input.dataset.map,input.value.trim()])); }
async function refreshCases(selectId='optc-h201') { const cases=await api('/api/cases');const select=$('#caseSelect');select.innerHTML=cases.map(item=>`<option value="${escapeText(item.case_id)}">${escapeText(item.case_name)}${item.kind==='uploaded'?` · ${escapeText(item.scoring_mode)}`:''}</option>`).join('');select.value=selectId; }
async function loadCase(caseId) {
  currentCaseId=caseId;currentCheckpoint=null;selectedEvent=null;setLoading('Loading case replay…');
  try { appData=await api(`/api/bootstrap?case_id=${encodeURIComponent(caseId)}`);if(!appData.ready)throw new Error(appData.message);
    $('#caseNotes').value=localStorage.getItem(`cybertwin.${caseId}.notes`)||'';
    if(caseId==='optc-h201') {
      $('.case-panel h1').innerHTML='DARPA OpTC <span>h201</span>';$('.case-id').textContent='case · optc-h201-2019-09-23';
      $('.case-description').textContent='Held-out endpoint provenance replay. Seven benign days seed the baseline; Sep 23 events update the investigation state in timestamp order.';
      document.querySelectorAll('.case-meta b')[0].textContent='PIDSMaker preprocessed';document.querySelectorAll('.case-meta b')[1].textContent='Locally hashed · unverified';
      document.querySelector('.metric-panel .panel-kicker').textContent='BASELINE PERFORMANCE';$('.metric-note').textContent='Held-out labels are evaluation-only. These aggregate metrics are not per-event confidence.';
    } else {
      $('.case-panel h1').textContent=appData.dataset;$('.case-id').textContent=`case · ${caseId}`;
      $('.case-description').textContent=appData.metrics.scoring_mode==='evidence replay only'?'Uploaded evidence replayed in timestamp order. No baseline was supplied, so anomaly and attack verdicts are unavailable.':`Uploaded incident replayed against ${fmt(appData.metrics.baseline_edges)} benign baseline edges. Scores rank unusual relationships; they are not attack confirmations.`;
      document.querySelectorAll('.case-meta b')[0].textContent=appData.metrics.scoring_mode==='evidence replay only'?'User upload · evidence only':'User upload · benign baseline';document.querySelectorAll('.case-meta b')[1].textContent='Locally hashed · unverified';
    }
    renderOverview();renderFindings();renderState(appData.state);renderGraph();renderTimeline();renderHistory();const first=appData.candidates[0];if(first)await selectEvent(first.event_uuid);
  } catch(error){setLoading(error.message);}
}
async function submitNewCase(event) {
  event.preventDefault();const errorBox=$('#uploadError');errorBox.textContent='';const incident=$('#incidentFiles').files,baseline=$('#baselineFiles').files;
  if(!incident.length){errorBox.textContent='Choose at least one incident file.';return;}
  if([...incident,...baseline].some(file=>file.size>25*1024*1024)||[...incident,...baseline].reduce((sum,file)=>sum+file.size,0)>100*1024*1024){errorBox.textContent='File limit: 25 MB each, 100 MB combined.';return;}
  const form=new FormData();form.append('case_name',$('#uploadForm [name="case_name"]').value);form.append('incident_mappings',JSON.stringify(mapping('incident')));form.append('baseline_mappings',JSON.stringify(mapping('baseline')));
  [...incident].forEach(file=>form.append('incident_files',file,file.name));[...baseline].forEach(file=>form.append('baseline_files',file,file.name));
  const button=$('#submitUpload');button.disabled=true;button.textContent='Normalizing and replaying…';
  try {const response=await fetch('/api/cases',{method:'POST',body:form});const result=await response.json();if(!response.ok)throw new Error(result.error||'Upload failed');$('#uploadDialog').close();$('#uploadForm').reset();document.querySelector('.baseline-details').classList.remove('enabled');await refreshCases(result.case_id);await loadCase(result.case_id);showToast('Case created and replayed locally');}
  catch(error){errorBox.textContent=error.message;}finally{button.disabled=false;button.textContent='Create case and replay';}
}

async function main() {
  setLoading('Loading the local case replay…'); wireControls();
  try {
    await refreshCases(); await loadCase('optc-h201');
  } catch(error){setLoading(`Dashboard could not read its local reports: ${error.message}`);}
}

main();
