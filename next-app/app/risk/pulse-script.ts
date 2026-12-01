/**
 * Risk pulse poller.
 *
 * Runs one bounded polling loop for the risk page. The loop stops itself when
 * the page unmounts (the #pulse target disappears), skips fetches while the tab
 * is hidden, and a newer injection cancels the previous loop instead of
 * stacking a second one.
 */
export const PULSE_SCRIPT = `
(function(){
  const TIMER_KEY = '__gienRiskPulseTimer';
  const TOKEN_KEY = '__gienRiskPulseToken';
  const INTERVAL_MS = 6000;

  const token = Date.now().toString(36) + Math.random().toString(36).slice(2);
  if (window[TIMER_KEY]) { clearTimeout(window[TIMER_KEY]); window[TIMER_KEY] = null; }
  window[TOKEN_KEY] = token;

  const isCurrent = function(){ return window[TOKEN_KEY] === token; };
  const target = function(){ return document.getElementById('pulse'); };
  const stop = function(){ if (window[TIMER_KEY]) { clearTimeout(window[TIMER_KEY]); window[TIMER_KEY] = null; } };

  async function tick(){
    // The page that owns this loop is gone, or a newer loop replaced it.
    if (!isCurrent() || !target()) { stop(); return; }

    if (document.visibilityState === 'visible') {
      try{
        const res = await fetch('/api/risk/scores');
        const json = await res.json();
        const ctx = json.series.find(function(s){ return s.key === 'context'; });
        const last = ctx && ctx.points && ctx.points.length ? ctx.points[ctx.points.length-1].v : 0;
        const pulseEl = target();
        if (pulseEl) pulseEl.textContent = 'Context risk: ' + Math.round(last);
        const iframe = document.getElementById('riskFrame');
        if (iframe && iframe.contentWindow) iframe.contentWindow.postMessage({type:'risk-pulse'}, '*');
      }catch(e){
        const pulseEl = target();
        if (pulseEl) pulseEl.textContent = 'Risk: n/a';
      }
    }

    if (isCurrent() && target()) window[TIMER_KEY] = setTimeout(tick, INTERVAL_MS);
  }

  tick();
})();
`;
