import { el, clear, mount } from '../dom.js';
import { getSquircleAvatarData, inlineSvgIcon } from '../icons.js';
import { renderColoredPassword, estimatePasswordStrength } from '../format.js';

function updateHeroPreviewAvatar(node, titleVal, urlVal, entry) {
  const cleanTitle = (titleVal || '').trim();
  const cleanUrl = (urlVal || '').trim();
  if (!cleanTitle && !cleanUrl && !entry?.username) {
    node.className = 'item-avatar item-avatar-hero item-avatar-glyph';
    node.dataset.kind = entry?.hasPasskey ? 'passkey' : 'note';
    node.replaceChildren(inlineSvgIcon(entry?.hasPasskey ? 'passkey' : 'note', 'ico'));
    node.style.removeProperty('--av-c1');
    node.style.removeProperty('--av-c2');
    node.style.removeProperty('--av-pastel-bg');
    node.style.removeProperty('--av-pastel-fg');
    return;
  }

  const av = getSquircleAvatarData(cleanTitle || entry?.title || 'Item', cleanUrl);
  node.className = 'item-avatar item-avatar-hero';
  node.dataset.kind = 'login';
  node.textContent = av.initials;
  node.style.setProperty('--av-c1', av.c1);
  node.style.setProperty('--av-c2', av.c2);
  node.style.setProperty('--av-pastel-bg', av.pastelBg);
  node.style.setProperty('--av-pastel-fg', av.pastelFg);
}

function buildModePills(name, options, initialVal, onChange) {
  const group = el('div', { className: 'editor-mode-pills' });
  for (const [val, label] of options) {
    const input = el('input', {
      type: 'radio',
      name,
      value: val,
      checked: val === initialVal,
      onChange: () => onChange(val),
    });
    group.appendChild(el('label', { className: 'editor-mode-pill' }, input, el('span', null, label)));
  }
  return group;
}

export function renderInPlaceEditor({
  container,
  mode = 'edit',
  entry = null,
  existingNotes = '',
  onSave,
  onCancel,
  onGenerateSecret,
}) {
  if (!container) return null;
  const isEdit = mode === 'edit' && Boolean(entry);
  const initialTitle = isEdit ? (entry.title || '') : entry ? `${entry.title || 'Entry'} (Copy)` : '';
  const initialUsername = entry?.username || '';
  const initialUrl = entry?.url || '';
  const initialFolder = entry?.folder || '';
  const initialCollection = entry?.collection || '';
  const initialNotes = isEdit ? (existingNotes || '') : '';

  let pwMode = isEdit ? 'keep' : 'set';
  let totpMode = isEdit ? 'keep' : 'set';
  let genMode = 'password';
  let latestGenerated = '';

  const formId = 'inline-edit-form';
  const saveBtn = el(
    'button',
    {
      type: 'submit',
      id: 'inline-edit-save-btn',
      className: 'btn btn-primary btn-sm',
      form: formId,
    },
    'Save',
  );

  const cancelBtn = el(
    'button',
    {
      type: 'button',
      id: 'inline-edit-cancel-btn',
      className: 'btn btn-ghost btn-sm',
      onClick: onCancel,
    },
    el('span', null, 'Cancel'),
    el('kbd', null, 'Esc'),
  );

  const stickyLabel = isEdit ? `Editing #${entry.id}` : entry ? 'Duplicate Item' : 'New Item';
  const stickyBar = el(
    'header',
    { className: 'detail-sticky-bar' },
    el('div', { className: 'detail-sticky-left' }, el('span', { className: 'editor-status-badge' }, stickyLabel)),
    el('div', { className: 'detail-sticky-actions' }, cancelBtn, saveBtn),
  );

  const errorBanner = el('p', {
    id: 'inline-edit-error',
    className: 'form-error',
    role: 'alert',
    hidden: true,
  });

  const avatarPreview = el('div', { id: 'inline-edit-avatar', ariaHidden: 'true' });
  const titleInput = el('input', {
    id: 'inline-edit-title',
    name: 'title',
    type: 'text',
    className: 'editor-hero-title-input',
    maxlength: '127',
    required: true,
    autocomplete: 'off',
    placeholder: 'Item title',
    value: initialTitle,
  });

  const usernameInput = el('input', {
    id: 'inline-edit-username',
    name: 'username',
    type: 'text',
    maxlength: '127',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    placeholder: 'username or email',
    value: initialUsername,
  });

  const pwInput = el('input', {
    id: 'inline-edit-password',
    name: 'password',
    type: 'password',
    maxlength: '255',
    autocomplete: 'new-password',
    disabled: isEdit,
    placeholder: isEdit
      ? (entry.hasPassword ? '(keeping existing password)' : '(no password set)')
      : 'Enter or generate a strong password',
  });

  const pwToggleBtn = el(
    'button',
    {
      type: 'button',
      id: 'inline-edit-pw-toggle',
      className: 'btn btn-subtle btn-sm',
      ariaPressed: 'false',
      onClick: () => {
        const show = pwInput.type === 'password';
        pwInput.type = show ? 'text' : 'password';
        pwToggleBtn.textContent = show ? 'Hide' : 'Show';
        pwToggleBtn.setAttribute('aria-pressed', show ? 'true' : 'false');
      },
    },
    'Show',
  );

  const genTriggerBtn = el(
    'button',
    {
      type: 'button',
      id: 'inline-gen-popover-btn',
      className: 'btn btn-secondary btn-sm',
      popovertarget: 'inline-gen-popover',
      ariaExpanded: 'false',
    },
    inlineSvgIcon('dice', 'ico ico-xs'),
    el('span', null, 'Generate'),
  );

  const strengthBar = el('div', { id: 'inline-edit-strength-bar', className: 'strength-bar' });
  const strengthLabel = el('span', { id: 'inline-edit-strength-label', className: 'field-hint' }, '');

  const syncStrength = () => {
    const s = estimatePasswordStrength(pwInput.value);
    strengthBar.style.setProperty('--pw-pct', `${s.pct}%`);
    strengthBar.style.setProperty('--pw-bar-color', s.color);
    if (!pwInput.value) {
      strengthLabel.textContent = isEdit && pwMode === 'keep' ? 'Existing password untouched unless replaced.' : '';
    } else {
      const tier = s.tier.charAt(0).toUpperCase() + s.tier.slice(1);
      strengthLabel.textContent = `${tier} (${s.bits} bits estimated)`;
    }
  };

  // Inline Password Generator Popover Elements
  const genPreviewBox = el('div', { id: 'inline-gen-preview', className: 'inline-gen-preview mono-text' }, 'Generating…');
  const genEntropyPill = el('span', { className: 'strength-pill', dataset: { tier: 'strong' } }, '—');

  const pwLenVal = el('strong', null, '24');
  const pwLenRange = el('input', { type: 'range', min: '8', max: '64', value: '24' });
  const chkUpper = el('input', { type: 'checkbox', checked: true });
  const chkLower = el('input', { type: 'checkbox', checked: true });
  const chkDigits = el('input', { type: 'checkbox', checked: true });
  const chkSymbols = el('input', { type: 'checkbox', checked: true });

  const pwOptsPane = el(
    'div',
    { className: 'inline-gen-opts' },
    el('div', { className: 'inline-gen-range-row' }, el('span', null, 'Length: ', pwLenVal), pwLenRange),
    el(
      'div',
      { className: 'inline-gen-flags' },
      el('label', { className: 'chip-check' }, chkUpper, 'A-Z'),
      el('label', { className: 'chip-check' }, chkLower, 'a-z'),
      el('label', { className: 'chip-check' }, chkDigits, '0-9'),
      el('label', { className: 'chip-check' }, chkSymbols, '!@#'),
    ),
  );

  const ppWordsVal = el('strong', null, '5');
  const ppWordsRange = el('input', { type: 'range', min: '3', max: '10', value: '5' });
  const ppNumChk = el('input', { type: 'checkbox', checked: true });
  const ppOptsPane = el(
    'div',
    { className: 'inline-gen-opts', hidden: true },
    el('div', { className: 'inline-gen-range-row' }, el('span', null, 'Words: ', ppWordsVal), ppWordsRange),
    el('label', { className: 'chip-check' }, ppNumChk, 'Append digit'),
  );

  const pinLenVal = el('strong', null, '6');
  const pinLenRange = el('input', { type: 'range', min: '4', max: '12', value: '6' });
  const pinOptsPane = el(
    'div',
    { className: 'inline-gen-opts', hidden: true },
    el('div', { className: 'inline-gen-range-row' }, el('span', null, 'Digits: ', pinLenVal), pinLenRange),
  );

  const runPreview = async () => {
    const payload = { mode: genMode, copy: false };
    if (genMode === 'password') {
      payload.length = Number(pwLenRange.value) || 24;
      payload.upper = chkUpper.checked;
      payload.lower = chkLower.checked;
      payload.digits = chkDigits.checked;
      payload.symbols = chkSymbols.checked;
      payload.noAmbiguous = true;
    } else if (genMode === 'passphrase') {
      payload.words = Number(ppWordsRange.value) || 5;
      payload.separator = '-';
      payload.capitalize = true;
      payload.includeNumber = ppNumChk.checked;
    } else {
      payload.length = Number(pinLenRange.value) || 6;
    }
    try {
      const res = await onGenerateSecret(payload);
      latestGenerated = res.password || '';
      renderColoredPassword(genPreviewBox, latestGenerated);
      const tier = res.strengthTier || 'strong';
      genEntropyPill.dataset.tier = tier;
      genEntropyPill.textContent = `${res.entropyBits || 0} bits · ${tier.toUpperCase()}`;
    } catch (err) {
      genPreviewBox.textContent = err.message || 'Generation failed';
    }
  };

  const tabBtns = [
    ['password', 'Password'],
    ['passphrase', 'Passphrase'],
    ['pin', 'PIN'],
  ].map(([m, lbl]) => {
    const btn = el(
      'button',
      {
        type: 'button',
        className: 'inline-gen-tab',
        ariaPressed: m === 'password' ? 'true' : 'false',
        onClick: () => {
          genMode = m;
          for (const b of tabBtns) {
            b.setAttribute('aria-pressed', b.dataset.mode === m ? 'true' : 'false');
          }
          pwOptsPane.hidden = m !== 'password';
          ppOptsPane.hidden = m !== 'passphrase';
          pinOptsPane.hidden = m !== 'pin';
          void runPreview();
        },
      },
      lbl,
    );
    btn.dataset.mode = m;
    return btn;
  });

  const syncRange = (slider) => {
    slider.style.setProperty('--attr-min', slider.min || '0');
    slider.style.setProperty('--attr-max', slider.max || '100');
    slider.style.setProperty('--control-value', slider.value);
  };

  for (const [ctrl, display] of [[pwLenRange, pwLenVal], [ppWordsRange, ppWordsVal], [pinLenRange, pinLenVal]]) {
    syncRange(ctrl);
    ctrl.addEventListener('input', () => {
      display.textContent = ctrl.value;
      syncRange(ctrl);
      void runPreview();
    });
  }
  for (const chk of [chkUpper, chkLower, chkDigits, chkSymbols, ppNumChk]) {
    chk.addEventListener('change', () => { void runPreview(); });
  }

  let pwModeGroup = null;
  const setPwMode = (val) => {
    pwMode = val;
    const enable = val === 'set';
    pwInput.disabled = !enable;
    if (!enable) pwInput.value = '';
    if (pwModeGroup) {
      const radio = pwModeGroup.querySelector(`input[value="${val}"]`);
      if (radio) radio.checked = true;
    }
    syncStrength();
  };

  const genPopover = el(
    'div',
    {
      id: 'inline-gen-popover',
      className: 'inline-gen-popover',
      popover: 'auto',
      onToggle: (e) => {
        const isOpen = e.newState === 'open';
        genTriggerBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
        if (isOpen) void runPreview();
      },
    },
    el('div', { className: 'inline-gen-tabs' }, ...tabBtns),
    el('div', { className: 'inline-gen-preview-head' }, genEntropyPill),
    genPreviewBox,
    pwOptsPane,
    ppOptsPane,
    pinOptsPane,
    el(
      'div',
      { className: 'inline-gen-actions' },
      el(
        'button',
        { type: 'button', className: 'btn btn-subtle btn-sm', onClick: () => { void runPreview(); } },
        'Regenerate',
      ),
      el(
        'button',
        {
          type: 'button',
          id: 'inline-gen-use-btn',
          className: 'btn btn-primary btn-sm',
          onClick: async () => {
            if (!latestGenerated) await runPreview();
            if (!latestGenerated) return;
            if (isEdit && pwMode !== 'set') setPwMode('set');
            pwInput.disabled = false;
            pwInput.value = latestGenerated;
            pwInput.type = 'text';
            pwToggleBtn.textContent = 'Hide';
            pwToggleBtn.setAttribute('aria-pressed', 'true');
            syncStrength();
            if (typeof genPopover.hidePopover === 'function') genPopover.hidePopover();
            pwInput.focus();
          },
        },
        'Use Password',
      ),
    ),
  );

  if (isEdit) {
    pwModeGroup = buildModePills(
      'inline-pw-mode',
      [['keep', 'Keep existing'], ['set', 'Replace'], ['clear', 'Clear']],
      'keep',
      setPwMode,
    );
  }

  pwInput.addEventListener('input', syncStrength);

  const totpInput = el('input', {
    id: 'inline-edit-totp',
    name: 'totp',
    type: 'text',
    maxlength: '255',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    disabled: isEdit,
    placeholder: isEdit
      ? (entry.hasTotp ? '(keeping existing TOTP)' : 'JBSWY3DPEHPK3PXP or otpauth://totp/...')
      : 'JBSWY3DPEHPK3PXP or otpauth://totp/...',
  });

  const totpModeGroup = isEdit
    ? buildModePills(
        'inline-totp-mode',
        [['keep', 'Keep existing'], ['set', 'Replace'], ['clear', 'Clear']],
        'keep',
        (val) => {
          totpMode = val;
          const enable = val === 'set';
          totpInput.disabled = !enable;
          if (!enable) totpInput.value = '';
        },
      )
    : null;

  const urlInput = el('input', {
    id: 'inline-edit-url',
    name: 'url',
    type: 'text',
    maxlength: '255',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    placeholder: 'https://example.com',
    value: initialUrl,
  });

  const folderInput = el('input', {
    id: 'inline-edit-folder',
    name: 'folder',
    type: 'text',
    maxlength: '127',
    list: 'folder-datalist',
    autocomplete: 'off',
    placeholder: 'e.g. Work, Finance',
    value: initialFolder,
  });

  const collectionInput = el('input', {
    id: 'inline-edit-collection',
    name: 'collection',
    type: 'text',
    maxlength: '255',
    list: 'collection-datalist',
    autocomplete: 'off',
    placeholder: 'e.g. Favorites, DevOps',
    value: initialCollection,
  });

  const notesCount = el('span', { className: 'field-hint' });
  const notesInput = el('input', {
    id: 'inline-edit-notes',
    name: 'notes',
    type: 'text',
    maxlength: '511',
    autocomplete: 'off',
    placeholder: 'Optional single-line notes',
    value: initialNotes,
  });

  const updateBytes = () => {
    const bytes = new TextEncoder().encode(notesInput.value || '').length;
    notesCount.textContent = `(${bytes} / 511 bytes, single-line)`;
  };
  notesInput.addEventListener('input', updateBytes);
  updateBytes();

  const refreshHeroPreview = () => {
    updateHeroPreviewAvatar(avatarPreview, titleInput.value, urlInput.value, entry);
  };
  titleInput.addEventListener('input', refreshHeroPreview);
  urlInput.addEventListener('input', refreshHeroPreview);
  refreshHeroPreview();
  syncStrength();

  const heroEditRow = el(
    'div',
    { className: 'inspector-hero editor-hero' },
    el(
      'div',
      { className: 'hero-identity editor-hero-identity' },
      avatarPreview,
      el(
        'div',
        { className: 'editor-hero-field' },
        el('label', { htmlFor: 'inline-edit-title', className: 'field-label' }, 'Title'),
        titleInput,
      ),
    ),
  );

  const credsCard = el(
    'section',
    { className: 'detail-card detail-card-grouped', ariaLabelledby: 'edit-creds-heading' },
    el('h2', { id: 'edit-creds-heading', className: 'card-section-title' }, 'Credentials'),
    el(
      'div',
      { className: 'editor-field-row' },
      el('label', { htmlFor: 'inline-edit-username', className: 'field-label' }, 'Username / Email'),
      usernameInput,
    ),
    el(
      'div',
      { className: 'editor-field-row' },
      el('label', { htmlFor: 'inline-edit-password', className: 'field-label' }, 'Password'),
      pwModeGroup,
      el('div', { className: 'input-with-actions' }, pwInput, pwToggleBtn, genTriggerBtn),
      el('div', { className: 'strength-meter', ariaHidden: 'true' }, strengthBar),
      strengthLabel,
      genPopover,
    ),
    el(
      'div',
      { className: 'editor-field-row' },
      el('label', { htmlFor: 'inline-edit-totp', className: 'field-label' }, 'One-Time Password (TOTP)'),
      totpModeGroup,
      totpInput,
    ),
  );

  const orgCard = el(
    'section',
    { className: 'detail-card detail-card-grouped', ariaLabelledby: 'edit-web-heading' },
    el('h2', { id: 'edit-web-heading', className: 'card-section-title' }, 'Website & Organization'),
    el(
      'div',
      { className: 'editor-field-row' },
      el('label', { htmlFor: 'inline-edit-url', className: 'field-label' }, 'Website URL'),
      urlInput,
    ),
    el(
      'div',
      { className: 'field-row-split editor-split-row' },
      el('div', { className: 'field' }, el('label', { htmlFor: 'inline-edit-folder', className: 'field-label' }, 'Folder'), folderInput),
      el('div', { className: 'field' }, el('label', { htmlFor: 'inline-edit-collection', className: 'field-label' }, 'Collection'), collectionInput),
    ),
    entry?.hasPasskey
      ? el('p', { className: 'info-pill editor-passkey-note' }, 'FIDO2 Passkey attached to this item will be preserved untouched.')
      : null,
  );

  const notesCard = el(
    'section',
    { className: 'detail-card detail-card-grouped', ariaLabelledby: 'edit-notes-heading' },
    el('h2', { id: 'edit-notes-heading', className: 'card-section-title' }, 'Notes'),
    el(
      'div',
      { className: 'editor-field-row' },
      el('div', { className: 'field-label-bar' }, el('label', { htmlFor: 'inline-edit-notes', className: 'field-label' }, 'Secure Notes'), notesCount),
      notesInput,
    ),
  );

  const form = el(
    'form',
    {
      id: formId,
      className: 'detail-canvas-body editor-form-body',
      onSubmit: async (e) => {
        e.preventDefault();
        errorBanner.hidden = true;
        saveBtn.disabled = true;
        try {
          await onSave({
            mode,
            id: isEdit ? entry.id : null,
            title: titleInput.value.trim(),
            username: usernameInput.value.trim(),
            url: urlInput.value.trim(),
            folder: folderInput.value.trim(),
            collection: collectionInput.value.trim(),
            passwordMode: pwMode,
            password: pwMode === 'set' ? pwInput.value : '',
            totpMode,
            totp: totpMode === 'set' ? totpInput.value.trim() : '',
            notes: notesInput.value.trim(),
          });
        } catch (err) {
          errorBanner.textContent = err.message || 'Failed to save entry';
          errorBanner.hidden = false;
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    errorBanner,
    heroEditRow,
    el('div', { className: 'detail-cards' }, credsCard, orgCard, notesCard),
  );

  clear(container);
  mount(container, stickyBar, form);

  return { titleInput, saveBtn, cancelBtn, errorBanner, genPopover };
}
