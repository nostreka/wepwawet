// Nostreka Brand Kit v1.1 §04 — the descriptor algorithm. Vertical lockup descriptors are set by this
// function, never by hand. nkDescriptor() is the normative algorithm (pure); nkApplyDescriptors() runs it
// in a browser on every [data-nk-desc] whose sibling [data-nk-wm] is the wordmark. The Brand Kit page and
// the design system both load this file — there is no second implementation.
function nkDescriptor(wordmarkWidthPx, wordmarkSizePx, descriptorText, measureFn){
  // measureFn(text, sizePx, weight) → natural width in px at zero tracking, caps
  const BUDGET=0.92, FLOOR=0.32, SIZE_BASE=0.46, SIZE_MAX=0.54,
        T_BASE=0.26, T_MIN=0.12, T_MAX=0.30;
  const chars=descriptorText.trim().length;
  let s=SIZE_BASE*wordmarkSizePx, t=T_BASE, weight=500;
  const natPerPx=measureFn(descriptorText,s,weight)/s;
  const width=(s,t)=>natPerPx*s + t*s*(chars-1);
  const budget=BUDGET*wordmarkWidthPx, floor=FLOOR*wordmarkWidthPx;
  if(width(s,t)>budget){                       // long names: compress
    t=Math.max(T_MIN,(budget/s-natPerPx)/(chars-1));
    if(width(s,t)>budget) s=budget/(natPerPx+t*(chars-1));
  } else if(width(s,t)<floor){                 // short names: gain mass (K6)
    s=Math.min(SIZE_MAX*wordmarkSizePx, floor/(natPerPx+t*(chars-1)));
    if(width(s,t)<floor) t=Math.min(T_MAX,(floor/s-natPerPx)/(chars-1));
    if(chars<=2 && width(s,t)<floor) weight=600;
  }
  return {fontSizePx:s, trackingEm:t, weight,
          marginRightEm:-t /* centers the tracked run */};
}

// Browser applier. Markup: a wordmark element carrying data-nk-wm and, in the same parent, the descriptor
// element carrying data-nk-desc (uppercase, brand face). Call again after the wordmark size or text changes.
function nkApplyDescriptors(root){
  var ctx=document.createElement('canvas').getContext('2d');
  function measure(text,sizePx,weight){
    ctx.font=weight+' '+sizePx+'px "Schibsted Grotesk"';
    return ctx.measureText(text.toUpperCase()).width;
  }
  (root||document).querySelectorAll('[data-nk-desc]').forEach(function(d){
    var wm=d.parentElement&&d.parentElement.querySelector('[data-nk-wm]');
    if(!wm) return;
    var W=wm.getBoundingClientRect().width, S=parseFloat(getComputedStyle(wm).fontSize);
    var text=(d.textContent||'').trim();
    if(!W||!text) return;
    var r=nkDescriptor(W,S,text,measure);
    d.style.fontSize=r.fontSizePx.toFixed(2)+'px';
    d.style.fontWeight=r.weight;
    d.style.letterSpacing=r.trackingEm.toFixed(3)+'em';
    d.style.marginRight=r.marginRightEm.toFixed(3)+'em';
  });
}
if(typeof document!=='undefined'&&document.fonts&&document.fonts.ready){
  document.fonts.ready.then(function(){ nkApplyDescriptors(document); });
}
