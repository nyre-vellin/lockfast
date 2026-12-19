import { clear, el, mount } from '../dom.js';
import { estimatePasswordStrength } from '../format.js';
import { icon } from '../icons.js';

function attachCapsLockWarning(input, hintEl) {
  if (!input || !hintEl) return;
  const check = (e) => {
    const caps = typeof e.getModifierState === 'function' && e.getModifierState('CapsLock');
    hintEl.hidden = !caps;
  };
  input.addEventListener('keydown', check);
  input.addEventListener('keyup', check);
  input.addEventListener('blur', () => {
    hintEl.hidden = true;
  });
}

function buildBrandBanner(subtitleText) {
  return el(
    'div',
    { className: 'gate-brand' },
    el('div', { className: 'gate-logo-squircle', 'aria-hidden': 'true' }, icon('vault', 'ico')),
    el(
      'div',
      null,
      el('h1', { className: 'gate-title', textContent: 'Lockfast' }),
      el('p', { className: 'muted gate-subtitle', textContent: subtitleText })
    )
  );
}

export function triggerUnlockShake(refs) {
  if (!refs || !refs.unlockCard) return;
  refs.unlockCard.classList.remove('animate-shake');
  void refs.unlockCard.offsetWidth;
  refs.unlockCard.classList.add('animate-shake');
}

export function renderLockScreen({ container, handlers }) {
  // -------- Card 1: Local Access Token --------
  const webTokenInput = el('input', {
    id: 'web-token-input',
    type: 'password',
    required: true,
    autocomplete: 'off',
    placeholder: 'Paste LOCKFAST_WEB_TOKEN (>= 32 chars)',
  });
  const authError = el('p', { id: 'auth-error', className: 'form-error', role: 'alert', hidden: true });
  const authSubmitBtn = el('button', {
    type: 'submit',
    id: 'auth-submit-btn',
    className: 'btn btn-primary btn-block',
    textContent: 'Authenticate Browser',
  });

  const authCard = el(
    'section',
    { id: 'auth-card', className: 'gate-card', hidden: true, 'aria-labelledby': 'auth-heading' },
    buildBrandBanner('C11 XChaCha20-Poly1305 encrypted vault'),
    el('h2', { id: 'auth-heading', className: 'gate-heading', textContent: 'Local Session Verification' }),
    el('p', { className: 'muted', textContent: 'Enter the single-user local web access token generated for this server session.' }),
    el(
      'form',
      {
        id: 'auth-form',
        className: 'stack',
        onSubmit: async (e) => {
          e.preventDefault();
          authError.hidden = true;
          authSubmitBtn.disabled = true;
          try {
            await handlers.onAuthenticate(webTokenInput.value.trim());
          } catch (err) {
            authError.textContent = err?.message || 'Authentication failed';
            authError.hidden = false;
          } finally {
            authSubmitBtn.disabled = false;
          }
        },
      },
      el('div', { className: 'field' }, el('label', { for: 'web-token-input', textContent: 'Local Access Token' }), webTokenInput),
      authError,
      authSubmitBtn
    )
  );

  // -------- Card 2: Create Master Password --------
  const createPassword = el('input', {
    id: 'create-password',
    type: 'password',
    required: true,
    minlength: '8',
    maxlength: '255',
    autocomplete: 'new-password',
    placeholder: 'Minimum 8 characters',
  });
  const createConfirm = el('input', {
    id: 'create-password-confirm',
    type: 'password',
    required: true,
    minlength: '8',
    maxlength: '255',
    autocomplete: 'new-password',
    placeholder: 'Re-enter master password',
  });
  const createStrengthBar = el('div', { id: 'create-strength-bar', className: 'strength-bar' });
  const createStrengthLabel = el('span', { className: 'muted', textContent: 'Enter at least 8 characters' });
  const createError = el('p', { id: 'create-error', className: 'form-error', role: 'alert', hidden: true });
  const createSubmitBtn = el('button', {
    type: 'submit',
    id: 'create-submit-btn',
    className: 'btn btn-primary btn-block',
    textContent: 'Create Encrypted Vault',
  });

  createPassword.addEventListener('input', () => {
    const info = estimatePasswordStrength(createPassword.value);
    createStrengthBar.style.width = `${info.score}%`;
    createStrengthBar.dataset.tier = info.tier;
    createStrengthLabel.textContent = info.score > 0 ? `${info.label} · ${info.entropyBits} bits` : 'Enter at least 8 characters';
  });

  const createCard = el(
    'section',
    { id: 'create-card', className: 'gate-card', hidden: true, 'aria-labelledby': 'create-heading' },
    buildBrandBanner('Initialize your local encrypted SQLite vault'),
    el('h2', { id: 'create-heading', className: 'gate-heading', textContent: 'Create Master Password' }),
    el('p', { className: 'muted', textContent: 'Derives an Argon2id KEK wrapping a random 256-bit DEK cached inside locked agent memory.' }),
    el(
      'form',
      {
        id: 'create-form',
        className: 'stack',
        onSubmit: async (e) => {
          e.preventDefault();
          createError.hidden = true;
          if (createPassword.value !== createConfirm.value) {
            createError.textContent = 'Passwords do not match';
            createError.hidden = false;
            return;
          }
          createSubmitBtn.disabled = true;
          try {
            await handlers.onCreateVault(createPassword.value);
          } catch (err) {
            createError.textContent = err?.message || 'Failed to create vault';
            createError.hidden = false;
          } finally {
            createSubmitBtn.disabled = false;
          }
        },
      },
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'create-password', textContent: 'Master Password' }),
        createPassword,
        el('div', { className: 'strength-meter', 'aria-hidden': 'true' }, createStrengthBar),
        createStrengthLabel
      ),
      el('div', { className: 'field' }, el('label', { for: 'create-password-confirm', textContent: 'Confirm Master Password' }), createConfirm),
      createError,
      createSubmitBtn
    )
  );

  // -------- Card 3: Master Password Unlock (+ Multi-Vault Selector & Recovery) --------
  const vaultSelectWrap = el('div', { id: 'gate-vault-picker', className: 'gate-vault-picker', hidden: true });
  const vaultSelect = el('select', {
    id: 'gate-vault-select',
    className: 'gate-vault-select',
    'aria-label': 'Select vault to unlock',
    onChange: async (e) => {
      await handlers.onSwitchVaultGate?.(e.target.value);
    },
  });
  vaultSelectWrap.appendChild(vaultSelect);

  const unlockSubtitle = el('p', { id: 'unlock-subtitle', className: 'muted', textContent: 'Enter your Master Password to unlock' });
  const masterPassword = el('input', {
    id: 'master-password',
    type: 'password',
    required: true,
    autocomplete: 'current-password',
    placeholder: 'Master password',
  });
  const capsLockHint = el('span', { className: 'capslock-hint', hidden: true, textContent: 'Caps Lock is on' });
  attachCapsLockWarning(masterPassword, capsLockHint);

  const unlockSubmitBtn = el(
    'button',
    {
      type: 'submit',
      id: 'unlock-submit-btn',
      className: 'btn btn-primary unlock-arrow-btn',
      'aria-label': 'Unlock vault',
      title: 'Unlock vault',
    },
    icon('unlock', 'ico ico-sm')
  );
  const unlockError = el('p', { id: 'unlock-error', className: 'form-error', role: 'alert', hidden: true });

  const recoverPanel = el('div', { id: 'recover-panel', className: 'recover-box', hidden: true });
  const recoverShares = el('textarea', {
    id: 'recover-shares-input',
    rows: '4',
    placeholder: 'LFRK-1-...\n-or-\nLFSS-1-2of3-...\nLFSS-2-2of3-...',
    spellcheck: 'false',
  });
  const recoverNewPw = el('input', {
    id: 'recover-new-pw',
    type: 'password',
    minlength: '8',
    maxlength: '255',
    required: true,
    autocomplete: 'new-password',
    placeholder: 'New Master Password (>= 8 chars)',
  });
  const recoverConfirmPw = el('input', {
    id: 'recover-confirm-pw',
    type: 'password',
    minlength: '8',
    maxlength: '255',
    required: true,
    autocomplete: 'new-password',
    placeholder: 'Confirm New Master Password',
  });
  const recoverError = el('p', { id: 'recover-error', className: 'form-error', role: 'alert', hidden: true });
  const recoverSubmitBtn = el('button', {
    type: 'submit',
    id: 'recover-submit-btn',
    className: 'btn btn-secondary btn-sm',
    textContent: 'Recover & Reset Master Password',
  });

  const recoverToggleBtn = el('button', {
    type: 'button',
    id: 'toggle-recover-btn',
    className: 'btn-text',
    'aria-expanded': 'false',
    textContent: 'Recover with Emergency Key or Shamir Shares',
    onClick: () => {
      const open = recoverPanel.hidden;
      recoverPanel.hidden = !open;
      recoverToggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open) recoverShares.focus();
    },
  });

  mount(
    recoverPanel,
    el(
      'form',
      {
        id: 'recover-form',
        className: 'stack',
        onSubmit: async (e) => {
          e.preventDefault();
          recoverError.hidden = true;
          if (recoverNewPw.value !== recoverConfirmPw.value) {
            recoverError.textContent = 'New passwords do not match';
            recoverError.hidden = false;
            return;
          }
          const shares = recoverShares.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
          if (shares.length === 0) {
            recoverError.textContent = 'Paste your Emergency Recovery Key or Shamir shares (one per line)';
            recoverError.hidden = false;
            return;
          }
          recoverSubmitBtn.disabled = true;
          try {
            await handlers.onRecoverVault(shares, recoverNewPw.value);
          } catch (err) {
            recoverError.textContent = err?.message || 'Recovery failed';
            recoverError.hidden = false;
          } finally {
            recoverSubmitBtn.disabled = false;
          }
        },
      },
      el('div', { className: 'field' }, el('label', { for: 'recover-shares-input', textContent: 'Emergency Key (LFRK-...) or M Shamir Shares' }), recoverShares),
      el('div', { className: 'field' }, el('label', { for: 'recover-new-pw', textContent: 'New Master Password' }), recoverNewPw),
      el('div', { className: 'field' }, el('label', { for: 'recover-confirm-pw', textContent: 'Confirm New Master Password' }), recoverConfirmPw),
      recoverError,
      recoverSubmitBtn
    )
  );

  const registryBanner = el(
    'div',
    { id: 'gate-registry-banner', className: 'warn-box stack', hidden: true },
    el('strong', { id: 'gate-registry-title', textContent: 'Vault registry requires attention' }),
    el('p', { id: 'gate-registry-msg', className: 'muted', textContent: '' }),
    el(
      'button',
      {
        type: 'button',
        id: 'gate-registry-reset-btn',
        className: 'btn btn-danger btn-sm',
        textContent: 'Reset Corrupted Registry',
        onClick: async () => {
          await handlers.onResetRegistry?.();
        },
      }
    )
  );

  const agentBadge = el('span', { id: 'unlock-agent-badge', className: 'gate-chip', textContent: 'Agent: —' });
  const versionBadge = el('span', { id: 'unlock-version-badge', className: 'gate-chip muted', textContent: 'Lockfast C11' });

  const unlockCard = el(
    'section',
    { id: 'unlock-card', className: 'gate-card gate-card-unlock', hidden: true, 'aria-labelledby': 'unlock-heading' },
    buildBrandBanner('XChaCha20-Poly1305 · Argon2id · Safe Local Bridge'),
    registryBanner,
    vaultSelectWrap,
    el('h2', { id: 'unlock-heading', className: 'gate-heading', textContent: 'Unlock Vault' }),
    unlockSubtitle,
    el(
      'form',
      {
        id: 'unlock-form',
        className: 'stack',
        onSubmit: async (e) => {
          e.preventDefault();
          unlockError.hidden = true;
          unlockSubmitBtn.disabled = true;
          try {
            await handlers.onUnlockVault(masterPassword.value);
          } catch (err) {
            unlockError.textContent = err?.message || 'Unlock failed';
            unlockError.hidden = false;
            triggerUnlockShake({ unlockCard });
            masterPassword.select();
          } finally {
            unlockSubmitBtn.disabled = false;
          }
        },
      },
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'master-password', className: 'visually-hidden', textContent: 'Master Password' }),
        el('div', { className: 'unlock-input-group' }, masterPassword, unlockSubmitBtn),
        capsLockHint
      ),
      unlockError
    ),
    el('div', { className: 'gate-foot' }, recoverToggleBtn, recoverPanel),
    el('div', { className: 'gate-badges' }, agentBadge, versionBadge)
  );

  clear(container);
  mount(container, authCard, createCard, unlockCard);

  return {
    authCard,
    authForm: authCard.querySelector('#auth-form'),
    webTokenInput,
    authError,
    createCard,
    createForm: createCard.querySelector('#create-form'),
    createPassword,
    createConfirm,
    createError,
    unlockCard,
    unlockForm: unlockCard.querySelector('#unlock-form'),
    vaultSelectWrap,
    vaultSelect,
    masterPassword,
    unlockError,
    unlockSubtitle,
    registryBanner,
    registryTitle: registryBanner.querySelector('#gate-registry-title'),
    registryMsg: registryBanner.querySelector('#gate-registry-msg'),
    agentBadge,
    versionBadge,
    recoverPanel,
    recoverToggleBtn,
    recoverError,
  };
}
