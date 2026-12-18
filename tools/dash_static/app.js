(function () {
  function apply() {
    var q = (document.querySelector('[data-filter],[data-filter-blocks]') || {}).value || '';
    q = q.toLowerCase();
    var sel = document.querySelector('[data-filter-status]');
    var st = sel ? sel.value : '';
    var n = 0;
    document.querySelectorAll('table.filterable tbody tr, table#et tbody tr, table#tt tbody tr, details.cov').forEach(function (r) {
      var ok = (r.getAttribute('data-text') || '').indexOf(q) !== -1 && (!st || r.getAttribute('data-status') === st);
      r.classList.toggle('hide', !ok);
      if (ok) n++;
    });
    var c = document.getElementById('cnt');
    if (c) c.textContent = n + ' shown';
  }
  document.querySelectorAll('[data-filter],[data-filter-status],[data-filter-blocks]').forEach(function (e) {
    e.addEventListener('input', apply);
    e.addEventListener('change', apply);
  });
})();
