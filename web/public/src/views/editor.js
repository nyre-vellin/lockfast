import { clear, el, mount } from '../dom.js';
import {
  CANONICAL_LIMITS,
  cloneTemplateSections,
  FIELD_TYPES,
  getCategoryMeta,
  ITEM_CATEGORIES,
  normalizeItemType,
} from '../categories.js';
import { createSquircleAvatar, estimatePasswordStrength, formatTotpCode } from '../format.js';
import { applyAvatar, icon } from '../icons.js';

const FIELD_TYPE_LABELS = {
  text: 'Text',
  concealed: 'Concealed',
  url: 'URL',
  totp: 'One-time password',
  email: 'Email',
  date: 'Date',
  monthYear: 'Month and year',
  phone: 'Phone',
  address: 'Address',
  sshKey: 'SSH private key',
  reference: 'Reference',
};

function createSectionRowUI(sectionData, onChangeCallback, availableEntries = []) {
  const titleInput = el('input', {
    type: 'text',
    className: 'section-title-input',
    maxlength: String(CANONICAL_LIMITS.sectionTitle || 256),
    value: sectionData.title || 'Details',
    placeholder: 'Section name (e.g. Recovery, Card)',
  });

  const fieldsList = el('div', { className: 'composer-sec-fields' });

  function addFieldRow(fld = { label: '', type: 'text', value: '' }) {
    const labelIn = el('input', {
      type: 'text',
      className: 'fld-label-input',
      maxlength: String(CANONICAL_LIMITS.fieldLabel || 256),
      value: fld.label || '',
      placeholder: 'Field name',
    });
    const typeSel = el(
      'select',
      { className: 'fld-type-select', 'aria-label': 'Field type' },
      ...FIELD_TYPES.map((value) =>
        el('option', { value, textContent: FIELD_TYPE_LABELS[value] || value })
      )
    );
    typeSel.value = FIELD_TYPES.includes(fld.type) ? fld.type : 'text';

    let secretVisible = false;
    const isSecretType = (t) => t === 'concealed' || t === 'totp' || t === 'sshKey';

    function buildValueControl(typeId, val) {
      const multi = typeId === 'sshKey' || typeId === 'address' || String(val || '').includes('\n');
      if (multi) {
        const ta = el('textarea', {
          className: `fld-value-input fld-value-textarea${typeId === 'sshKey' ? ' mono-text' : ''}${typeId === 'sshKey' && !secretVisible ? ' is-secret-blur' : ''}`,
          rows: typeId === 'sshKey' ? '3' : '2',
          maxlength: String(CANONICAL_LIMITS.fieldValue || 8192),
          placeholder: typeId === 'sshKey'
            ? '-----BEGIN OPENSSH PRIVATE KEY-----'
            : typeId === 'address'
              ? 'Street, City, Region, Postal Code, Country'
              : 'Value',
          autocomplete: typeId === 'address' ? 'street-address' : 'off',
          spellcheck: typeId === 'sshKey' ? 'false' : 'true',
        });
        ta.value = val || '';
        return ta;
      }

      const inputTypeMap = {
        email: 'email',
        phone: 'tel',
        url: 'url',
        date: (!val || /^\d{4}-\d{2}-\d{2}$/.test(String(val))) ? 'date' : 'text',
      };
      const resolvedType = (!secretVisible && ['concealed', 'totp'].includes(typeId))
        ? 'password'
        : (inputTypeMap[typeId] || 'text');
      const placeholderMap = {
        monthYear: 'MM/YYYY',
        date: 'YYYY-MM-DD',
        email: 'name@example.com',
        phone: '+1 555 0100',
        url: 'https://example.com',
        reference: 'Item UUID or choose from list',
        totp: 'otpauth:// or Base32 secret',
      };
      const inputModeMap = {
        email: 'email',
        phone: 'tel',
        url: 'url',
        monthYear: 'numeric',
      };
      return el('input', {
        type: resolvedType,
        className: `fld-value-input${typeId === 'sshKey' || typeId === 'totp' || typeId === 'reference' ? ' mono-text' : ''}`,
        maxlength: String(CANONICAL_LIMITS.fieldValue || 8192),
        value: val || '',
        placeholder: placeholderMap[typeId] || 'Value',
        inputmode: inputModeMap[typeId] || null,
        pattern: typeId === 'monthYear' ? '^(0[1-9]|1[0-2])/[0-9]{4}$' : null,
        autocomplete: typeId === 'concealed' ? 'new-password' : 'off',
        autocorrect: typeId === 'email' || typeId === 'url' || typeId === 'reference' ? 'off' : null,
        autocapitalize: typeId === 'email' || typeId === 'url' || typeId === 'reference' ? 'none' : null,
        spellcheck: typeId === 'email' || typeId === 'url' || typeId === 'reference' || typeId === 'totp' ? 'false' : null,
      });
    }

    let valInput = buildValueControl(typeSel.value, fld.value || '');
    const valWrap = el('div', { className: 'composer-fld-val-wrap' });
    let refSelect = null;

    function syncRefPicker() {
      if (refSelect) {
        refSelect.remove();
        refSelect = null;
      }
      if (typeSel.value === 'reference' && Array.isArray(availableEntries) && availableEntries.length > 0) {
        const refOpts = [el('option', { value: '', textContent: 'Pick referenced item…' })];
        for (const it of availableEntries) {
          if (!it?.uuid) continue;
          refOpts.push(el('option', {
            value: it.uuid,
            textContent: `${it.title || 'Untitled'}${it.vaultName ? ` [${it.vaultName}]` : ''}`,
          }));
        }
        refSelect = el('select', {
          className: 'fld-ref-select',
          'aria-label': 'Select referenced vault item',
          onChange: () => {
            if (refSelect.value) {
              valInput.value = refSelect.value;
              onChangeCallback?.();
            }
          },
        }, ...refOpts);
        if (valInput.value) refSelect.value = valInput.value;
        valWrap.appendChild(refSelect);
      }
    }

    const toggleEye = el(
      'button',
      {
        type: 'button',
        className: 'btn-icon btn-xs',
        title: 'Show / Hide field value',
        'aria-pressed': 'false',
        hidden: !isSecretType(typeSel.value),
        onClick: () => {
          secretVisible = !secretVisible;
          toggleEye.setAttribute('aria-pressed', secretVisible ? 'true' : 'false');
          if (valInput.tagName === 'TEXTAREA') {
            valInput.classList.toggle('is-secret-blur', typeSel.value === 'sshKey' && !secretVisible);
          } else {
            valInput.type = secretVisible || !['concealed', 'totp'].includes(typeSel.value) ? 'text' : 'password';
          }
        },
      },
      icon('eye', 'ico ico-xs')
    );

    function refreshValueControl(keepValue = true) {
      const prevVal = keepValue ? valInput.value : '';
      const next = buildValueControl(typeSel.value, prevVal);
      valInput.replaceWith(next);
      valInput = next;
      toggleEye.hidden = !isSecretType(typeSel.value);
      syncRefPicker();
    }

    typeSel.addEventListener('change', () => {
      secretVisible = false;
      toggleEye.setAttribute('aria-pressed', 'false');
      refreshValueControl(true);
      onChangeCallback?.();
    });

    valWrap.append(valInput, toggleEye);
    syncRefPicker();

    const delBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn-icon btn-xs text-danger',
        title: 'Remove field',
        'aria-label': 'Remove field',
        onClick: () => {
          row.remove();
          onChangeCallback?.();
        },
      },
      icon('x', 'ico ico-xs')
    );

    const row = el(
      'div',
      {
        className: 'composer-custom-fld',
        dataset: { fieldId: fld.id || '' },
      },
      labelIn,
      typeSel,
      valWrap,
      delBtn
    );
    fieldsList.appendChild(row);
  }

  for (const f of sectionData.fields || []) {
    addFieldRow(f);
  }

  const card = el(
    'div',
    { className: 'composer-section-card stack' },
    el(
      'div',
      { className: 'composer-sec-head' },
      titleInput,
      el(
        'div',
        { className: 'composer-sec-head-actions' },
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-ghost btn-xs',
            onClick: () => {
              addFieldRow({ label: '', type: 'text', value: '' });
              onChangeCallback?.();
            },
          },
          '+ Add Field'
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn-icon btn-xs text-danger',
            title: 'Remove section',
            'aria-label': 'Remove section',
            onClick: () => {
              card.remove();
              onChangeCallback?.();
            },
          },
          icon('trash', 'ico ico-xs')
        )
      )
    ),
    fieldsList
  );

  card._readSection = () => {
    const fields = [];
    for (const row of fieldsList.querySelectorAll('.composer-custom-fld')) {
      const fid = row.dataset.fieldId || '';
      const label = row.querySelector('.fld-label-input')?.value?.trim() || '';
      const type = row.querySelector('.fld-type-select')?.value || 'text';
      const value = row.querySelector('.fld-value-input')?.value || '';
      if (label || value) {
        const obj = { label: label || 'Field', type, value };
        if (fid) obj.id = fid;
        fields.push(obj);
      }
    }
    return {
      title: titleInput.value.trim() || 'Details',
      fields,
    };
  };

  return card;
}

export function renderInPlaceEditor({
  container,
  mode = 'create',
  entry = null,
  initialType = 'login',
  availableEntries = [],
  onSave,
  onCancel,
  onGenerate,
  onPreviewTotp,
  onDirtyChange = null,
}) {
  let activeType = normalizeItemType(mode === 'edit' ? (entry?.itemType || initialType || 'login') : (initialType || 'login'));
  let catMeta = getCategoryMeta(activeType);

  const isEdit = mode === 'edit' && entry != null;
  const avatarPreview = createSquircleAvatar({
    entry: {
      title: entry?.title || 'New Item',
      url: entry?.url || '',
      itemType: activeType,
    },
    sizeClass: 'lg',
  });

  const typeSelect = el(
    'select',
    { id: 'ed-item-type', className: 'ed-type-select', 'aria-label': 'Item template category' },
    ...ITEM_CATEGORIES.map((c) => el('option', { value: c.id, textContent: c.label }))
  );
  typeSelect.value = activeType;

  const titleInput = el('input', {
    id: 'ed-title',
    type: 'text',
    className: 'ed-title-input',
    maxlength: '127',
    required: true,
    value: entry?.title || '',
    placeholder: `${catMeta.label} name…`,
  });

  const usernameInput = el('input', {
    id: 'ed-username',
    type: 'text',
    maxlength: '127',
    value: entry?.username || '',
    placeholder: catMeta.primaryUserPlaceholder || 'alice@example.com',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
  });
  const usernameLabelEl = el('label', { for: 'ed-username', textContent: catMeta.primaryUserLabel || 'Username' });

  const pwInput = el('input', {
    id: 'ed-password',
    type: 'password',
    maxlength: '255',
    value: entry?.password || '',
    placeholder: isEdit ? 'Password (loaded securely)' : 'Enter or generate a strong password',
    autocomplete: 'new-password',
  });
  const pwLabelEl = el('label', { for: 'ed-password', textContent: catMeta.primarySecretLabel || 'Password' });

  const pwToggleBtn = el('button', {
    type: 'button',
    className: 'btn btn-subtle btn-sm',
    'aria-pressed': 'false',
    textContent: 'Show',
    onClick: () => {
      const nextShow = pwInput.type === 'password';
      pwInput.type = nextShow ? 'text' : 'password';
      pwToggleBtn.setAttribute('aria-pressed', nextShow ? 'true' : 'false');
      pwToggleBtn.textContent = nextShow ? 'Hide' : 'Show';
    },
  });

  const strengthBar = el('div', { id: 'ed-strength-bar', className: 'strength-bar' });
  const strengthText = el('span', { className: 'muted ed-strength-hint', textContent: 'Empty' });

  function updateStrength() {
    const info = estimatePasswordStrength(pwInput.value);
    strengthBar.style.width = `${info.score}%`;
    strengthBar.dataset.tier = info.tier;
    strengthText.textContent = info.score > 0 ? `${info.label} · ${info.entropyBits} bits` : 'Optional';
  }
  pwInput.addEventListener('input', updateStrength);

  // Sequenced Generator Popover with request ID guard
  let genMode = 'password';
  let genReqSeq = 0;
  let genSliderDebounce = null;
  const genPopover = el('div', {
    id: 'ed-gen-popover',
    className: 'inline-gen-popover popover-menu',
    popover: 'auto',
  });
  const genLenSlider = el('input', {
    id: 'ed-gen-len',
    type: 'range',
    min: '8',
    max: '64',
    value: '24',
  });
  const genLenReadout = el('strong', { textContent: '24' });
  const genModeToggle = el('button', {
    type: 'button',
    className: 'btn btn-subtle btn-xs',
    textContent: 'Passphrase',
  });

  async function applySequencedGen() {
    const seq = ++genReqSeq;
    const lenOrWords = genMode === 'passphrase' ? Math.max(4, Math.min(8, Math.round(Number(genLenSlider.value) / 6))) : Number(genLenSlider.value);
    const pw = await onGenerate({ mode: genMode, length: lenOrWords, words: lenOrWords });
    if (seq !== genReqSeq || !pw) return;
    pwInput.value = pw;
    updateStrength();
  }

  genLenSlider.addEventListener('input', () => {
    genLenReadout.textContent = genLenSlider.value;
    if (genSliderDebounce) clearTimeout(genSliderDebounce);
    genSliderDebounce = setTimeout(() => {
      void applySequencedGen();
    }, 90);
  });

  genModeToggle.addEventListener('click', async () => {
    genMode = genMode === 'password' ? 'passphrase' : 'password';
    genModeToggle.textContent = genMode === 'password' ? 'Passphrase' : 'Random chars';
    await applySequencedGen();
  });

  const genRefreshBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary btn-xs',
    textContent: 'Generate',
    onClick: () => void applySequencedGen(),
  });

  mount(
    genPopover,
    el(
      'div',
      { className: 'inline-gen-head' },
      el('span', { textContent: 'Strong Secret' }),
      el('div', { className: 'inline-gen-actions' }, genModeToggle, genRefreshBtn)
    ),
    el(
      'div',
      { className: 'inline-gen-controls' },
      el('label', { for: 'ed-gen-len' }, 'Length: ', genLenReadout),
      genLenSlider
    )
  );

  const genTriggerBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-secondary btn-sm',
      popovertarget: 'ed-gen-popover',
      onClick: () => {
        if (!pwInput.value) void applySequencedGen();
      },
    },
    icon('dice', 'ico ico-sm'),
    el('span', { textContent: 'Generate' })
  );

  // Websites (Primary + Extra URLs)
  const urlsContainer = el('div', { className: 'ed-urls-stack stack' });
  const primaryUrlInput = el('input', {
    id: 'ed-url',
    type: 'text',
    maxlength: '255',
    value: entry?.url || '',
    placeholder: 'https://example.com',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
  });

  function addExtraUrlRow(val = '') {
    const inp = el('input', {
      type: 'url',
      className: 'ed-extra-url-input',
      maxlength: '255',
      value: val,
      placeholder: 'https://alternate-domain.example',
      autocomplete: 'off',
      autocorrect: 'off',
      autocapitalize: 'none',
      spellcheck: 'false',
    });
    const rm = el(
      'button',
      {
        type: 'button',
        className: 'btn-icon btn-xs text-danger',
        title: 'Remove URL',
        onClick: () => {
          row.remove();
          emitDirtyState();
        },
      },
      icon('x', 'ico ico-xs')
    );
    const row = el('div', { className: 'input-with-actions' }, inp, rm);
    urlsContainer.appendChild(row);
  }
  for (const u of entry?.extraUrls || []) {
    addExtraUrlRow(u);
  }

  // TOTP + Live Debounced Preview Badge
  const totpInput = el('input', {
    id: 'ed-totp',
    type: 'text',
    maxlength: '255',
    value: entry?.totpSpec || '',
    placeholder: 'Base32 secret (JBSWY3D...) or otpauth://totp/...',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
  });
  const totpPreviewBadge = el('span', { className: 'ed-totp-preview', hidden: true });
  let totpDebounce = null;
  let totpPreviewSeq = 0;

  async function refreshTotpPreviewNow() {
    const spec = totpInput.value.trim();
    if (!spec || typeof onPreviewTotp !== 'function') {
      totpPreviewBadge.hidden = true;
      return;
    }
    const seq = ++totpPreviewSeq;
    try {
      const res = await onPreviewTotp(spec);
      if (seq !== totpPreviewSeq) return;
      totpPreviewBadge.hidden = false;
      totpPreviewBadge.classList.remove('is-error');
      totpPreviewBadge.textContent = `Live: ${formatTotpCode(res.totpCode)} (${res.totpRemainingSec}s)`;
    } catch {
      if (seq !== totpPreviewSeq) return;
      totpPreviewBadge.hidden = false;
      totpPreviewBadge.classList.add('is-error');
      totpPreviewBadge.textContent = 'Invalid secret format';
    }
  }
  totpInput.addEventListener('input', () => {
    if (totpDebounce) clearTimeout(totpDebounce);
    if (!totpInput.value.trim()) {
      totpPreviewBadge.hidden = true;
      return;
    }
    totpDebounce = setTimeout(() => {
      void refreshTotpPreviewNow();
    }, 280);
  });

  const folderInput = el('input', {
    id: 'ed-folder',
    type: 'text',
    maxlength: '127',
    value: entry?.folder || '',
    placeholder: 'e.g. Work, Personal',
    autocomplete: 'off',
  });
  folderInput.setAttribute('list', 'folder-datalist');

  const collectionInput = el('input', {
    id: 'ed-collection',
    type: 'text',
    maxlength: '255',
    value: entry?.collection || '',
    placeholder: 'e.g. Engineering, Ops',
    autocomplete: 'off',
  });
  collectionInput.setAttribute('list', 'collection-datalist');

  // Tag chip editor
  const tagsSet = new Set(Array.isArray(entry?.tags) ? entry.tags : []);
  const tagsWrap = el('div', { className: 'tags-editor-chips' });
  const tagInput = el('input', {
    id: 'ed-tag-input',
    type: 'text',
    maxlength: '40',
    placeholder: 'Add tag (Enter)…',
    autocomplete: 'off',
  });
  function renderTagChips() {
    clear(tagsWrap);
    for (const tag of tagsSet) {
      tagsWrap.appendChild(
        el(
          'span',
          { className: 'tag-chip' },
          el('span', { textContent: tag }),
          el(
            'button',
            {
              type: 'button',
              className: 'tag-chip-rm',
              'aria-label': `Remove tag ${tag}`,
              onClick: () => {
                tagsSet.delete(tag);
                renderTagChips();
                emitDirtyState();
              },
            },
            '×'
          )
        )
      );
    }
  }
  tagInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      const val = tagInput.value.replace(/,/g, '').trim();
      if (val && tagsSet.size < 32) {
        tagsSet.add(val.slice(0, 40));
        tagInput.value = '';
        renderTagChips();
        emitDirtyState();
      }
    }
  });
  renderTagChips();

  // Multi-line Notes (<textarea>)
  const notesByteCount = el('small', { id: 'ed-notes-bytes', className: 'muted' });
  const notesInput = el('textarea', {
    id: 'ed-notes',
    rows: activeType === 'note' ? '9' : '4',
    className: 'ed-notes-textarea',
    maxlength: '65536',
    placeholder: 'Multi-line private notes (supports Markdown headings, lists, code, quotes)…',
  });
  notesInput.value = entry?.notes || '';
  const updateNotesBytes = () => {
    const len = new TextEncoder().encode(notesInput.value || '').length;
    notesByteCount.textContent = `(${len.toLocaleString()} / 65,536 bytes)`;
  };
  notesInput.addEventListener('input', updateNotesBytes);
  updateNotesBytes();

  // Dirty snapshot tracking
  let initialSnapshot = '';
  let forceClean = false;
  function computeSnapshot() {
    const secs = [...sectionsContainer.children].map((card) => card._readSection?.() || null);
    const xUrls = [...urlsContainer.querySelectorAll('.ed-extra-url-input')].map((i) => i.value.trim());
    return JSON.stringify({
      type: typeSelect.value,
      title: titleInput.value,
      user: usernameInput.value,
      pw: pwInput.value,
      url: primaryUrlInput.value,
      xUrls,
      totp: totpInput.value,
      folder: folderInput.value,
      col: collectionInput.value,
      tags: [...tagsSet],
      tagDraft: tagInput.value,
      notes: notesInput.value,
      secs,
    });
  }
  function isDirty() {
    if (forceClean || !initialSnapshot) return false;
    return computeSnapshot() !== initialSnapshot;
  }
  function emitDirtyState() {
    forceClean = false;
    onDirtyChange?.(isDirty());
  }
  function markClean() {
    forceClean = true;
    initialSnapshot = computeSnapshot();
    onDirtyChange?.(false);
  }

  // Custom Sections container
  const sectionsContainer = el('div', { className: 'composer-sections-stack stack' });
  const initialSections =
    Array.isArray(entry?.sections) && entry.sections.length > 0
      ? entry.sections
      : cloneTemplateSections(activeType);
  for (const s of initialSections) {
    sectionsContainer.appendChild(createSectionRowUI(s, emitDirtyState, availableEntries));
  }

  // Template switching handler (only when creating or explicitly switching template)
  typeSelect.addEventListener('change', () => {
    activeType = typeSelect.value;
    catMeta = getCategoryMeta(activeType);
    usernameLabelEl.textContent = catMeta.primaryUserLabel || 'Username';
    usernameInput.placeholder = catMeta.primaryUserPlaceholder || '';
    pwLabelEl.textContent = catMeta.primarySecretLabel || 'Password';
    titleInput.placeholder = `${catMeta.label} name…`;
    notesInput.rows = activeType === 'note' ? 9 : 4;
    applyAvatar(avatarPreview, titleInput.value || catMeta.label, primaryUrlInput.value, activeType);

    const hasUserTypedCustom = [...sectionsContainer.querySelectorAll('.fld-value-input')].some((i) => i.value.trim() !== '');
    if (!isEdit && !hasUserTypedCustom) {
      clear(sectionsContainer);
      for (const s of cloneTemplateSections(activeType)) {
        sectionsContainer.appendChild(createSectionRowUI(s, emitDirtyState, availableEntries));
      }
    }
    emitDirtyState();
  });

  const errorBanner = el('p', { id: 'ed-error-banner', className: 'form-error', role: 'alert', hidden: true });
  const saveBtn = el('button', {
    type: 'submit',
    id: 'ed-save-btn',
    className: 'btn btn-primary btn-sm',
    textContent: isEdit ? 'Save Changes' : `Save ${catMeta.label}`,
  });
  const cancelBtn = el('button', {
    type: 'button',
    id: 'ed-cancel-btn',
    className: 'btn btn-ghost btn-sm',
    textContent: 'Cancel',
    onClick: onCancel,
  });

  const syncAvatar = () => applyAvatar(avatarPreview, titleInput.value || catMeta.label, primaryUrlInput.value, activeType);
  titleInput.addEventListener('input', syncAvatar);
  primaryUrlInput.addEventListener('input', syncAvatar);

  const toolbar = el(
    'div',
    { className: 'inspector-toolbar ed-toolbar' },
    el('span', { className: 'ed-mode-pill', textContent: isEdit ? 'Editing Item' : 'New Item' }),
    el('div', { className: 'inspector-toolbar-spacer' }),
    cancelBtn,
    saveBtn
  );

  const form = el(
    'form',
    {
      id: 'in-place-editor-form',
      className: 'ed-form stack',
      onSubmit: async (e) => {
        e.preventDefault();
        const extraTag = tagInput.value.replace(/,/g, '').trim();
        if (extraTag && tagsSet.size < 32) tagsSet.add(extraTag);

        const sections = [...sectionsContainer.children]
          .map((card) => card._readSection?.())
          .filter((s) => s && (s.fields.length > 0 || s.title !== 'Details'));
        const extraUrls = [...urlsContainer.querySelectorAll('.ed-extra-url-input')]
          .map((i) => i.value.trim())
          .filter(Boolean);

        errorBanner.hidden = true;
        saveBtn.disabled = true;
        try {
          await onSave({
            id: entry?.id || null,
            vaultUuid: entry?.vaultUuid || '',
            mode,
            itemType: activeType,
            favorite: Boolean(entry?.favorite),
            archived: Boolean(entry?.archived),
            title: titleInput.value.trim(),
            username: usernameInput.value,
            password: pwInput.value,
            url: primaryUrlInput.value.trim(),
            extraUrls,
            totp: totpInput.value.trim(),
            folder: folderInput.value.trim(),
            collection: collectionInput.value.trim(),
            tags: [...tagsSet],
            notes: notesInput.value,
            sections,
          });
          markClean();
        } catch (err) {
          errorBanner.textContent = err?.message || 'Failed to save item';
          errorBanner.hidden = false;
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    toolbar,
    el(
      'div',
      { className: 'ed-hero' },
      avatarPreview,
      el(
        'div',
        { className: 'ed-hero-fields' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'ed-item-type', textContent: 'Template Type' }),
          typeSelect
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'ed-title', textContent: 'Item Title *' }),
          titleInput
        )
      )
    ),
    el(
      'div',
      { className: 'ed-fields-group stack' },
      el('div', { className: 'field' }, usernameLabelEl, usernameInput),
      el(
        'div',
        { className: 'field' },
        pwLabelEl,
        el('div', { className: 'input-with-actions' }, pwInput, pwToggleBtn, genTriggerBtn, genPopover),
        el('div', { className: 'strength-meter-row' }, el('div', { className: 'strength-meter' }, strengthBar), strengthText)
      ),
      el(
        'div',
        { className: 'field' },
        el(
          'div',
          { className: 'field-label-split' },
          el('label', { for: 'ed-totp', textContent: 'Two-Factor Authentication (TOTP)' }),
          totpPreviewBadge
        ),
        totpInput
      ),
      el(
        'div',
        { className: 'field' },
        el(
          'div',
          { className: 'field-label-split' },
          el('label', { for: 'ed-url', textContent: 'Website Addresses' }),
          el(
            'button',
            {
              type: 'button',
              className: 'btn-text-xs',
              onClick: () => addExtraUrlRow(''),
            },
            '+ Add URL'
          )
        ),
        primaryUrlInput,
        urlsContainer
      ),
      sectionsContainer,
      el(
        'div',
        { className: 'composer-add-section-row' },
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary btn-xs',
            onClick: () => {
              sectionsContainer.appendChild(
                createSectionRowUI({ title: 'Additional Fields', fields: [{ label: '', type: 'text', value: '' }] }, emitDirtyState, availableEntries)
              );
              emitDirtyState();
            },
          },
          '+ Add Section'
        )
      ),
      el(
        'div',
        { className: 'form-grid' },
        el('div', { className: 'field' }, el('label', { for: 'ed-folder', textContent: 'Folder' }), folderInput),
        el('div', { className: 'field' }, el('label', { for: 'ed-collection', textContent: 'Collection' }), collectionInput)
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'ed-tag-input', textContent: 'Tags' }),
        el('div', { className: 'tags-editor-box' }, tagsWrap, tagInput)
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'ed-notes' }, 'Notes ', notesByteCount),
        notesInput
      ),
      entry?.hasPasskey ? el('p', { className: 'info-pill', textContent: 'Bound FIDO2 Passkey cryptographic material will be preserved untouched.' }) : null
    ),
    errorBanner
  );

  clear(container);
  mount(container, form);
  updateStrength();
  initialSnapshot = computeSnapshot();
  form.addEventListener('input', emitDirtyState);
  form.addEventListener('change', emitDirtyState);
  if (entry?.totpSpec) void refreshTotpPreviewNow();
  requestAnimationFrame(() => titleInput.focus());

  return { titleInput, saveBtn, cancelBtn, errorBanner, genPopover, isDirty, markClean };
}
