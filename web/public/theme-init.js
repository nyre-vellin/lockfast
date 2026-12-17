(() => {
  try {
    const stored = localStorage.getItem('lockfast-color-scheme');
    if (stored === 'light' || stored === 'dark') {
      const meta = document.querySelector('meta[name="color-scheme"]');
      if (meta) meta.setAttribute('content', stored);
    }
  } catch {}
})();
