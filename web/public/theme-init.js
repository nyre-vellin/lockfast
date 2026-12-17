(() => {
  try {
    const stored = localStorage.getItem('lockfast-color-scheme');
    if (stored === 'light' || stored === 'dark') {
      document.documentElement.dataset.theme = stored;
      const meta = document.querySelector('meta[name="color-scheme"]');
      if (meta) meta.setAttribute('content', stored);
    } else {
      delete document.documentElement.dataset.theme;
    }
  } catch {}
})();
