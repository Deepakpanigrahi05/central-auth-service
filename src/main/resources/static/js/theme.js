// Theme for the central login pages: Auto (follow the device) → Light → Dark. Remembered in localStorage.
(function () {
  var saved = null;
  try { saved = localStorage.getItem('theme'); } catch (e) {}
  if (saved === 'light' || saved === 'dark') document.documentElement.dataset.theme = saved;   // before the page draws

  var ICONS = {
    auto: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/></svg>',
    light: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    dark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg>'
  };
  var ORDER = ['auto', 'light', 'dark'];

  document.addEventListener('DOMContentLoaded', function () {
    var button = document.getElementById('theme');
    if (!button) return;
    var theme = document.documentElement.dataset.theme || 'auto';
    function show() {
      if (theme === 'auto') delete document.documentElement.dataset.theme;
      else document.documentElement.dataset.theme = theme;
      try { theme === 'auto' ? localStorage.removeItem('theme') : localStorage.setItem('theme', theme); } catch (e) {}
      button.innerHTML = ICONS[theme] + '<span>' + theme.charAt(0).toUpperCase() + theme.slice(1) + '</span>';
    }
    button.addEventListener('click', function () { theme = ORDER[(ORDER.indexOf(theme) + 1) % 3]; show(); });
    show();
  });
})();
