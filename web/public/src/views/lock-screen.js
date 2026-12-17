import { el, clear, mount } from '../dom.js';
import { inlineSvgIcon } from '../icons.js';
import { estimatePasswordStrength } from '../format.js';

function buildBrandEmblem() {
  return el(
    'div',
    { className: 'gate-squircle-emblem', ariaHidden: 'true' },
    el('img', { src: '/icon.svg', alt: '', width: '34', height: '34' }),
  );
}

export function triggerUnlockShake(refs) {
  const pill = refs?.unlockPillGroup;
  const input = refs?.masterPassword;
  if (pill) {
    pill.classList.remove('is-shaking');
    void pill.offsetWidth;
    pill.classList.add('is-shaking');
    const clearClass = () => pill.classList.remove('is-shaking');
    if (typeof pill.getAnimations === 'function' && pill.getAnimations().length === 0) {
      clearClass();
    } else {
      pill.addEventListener('animationend', clearClass, { once: true });
    }
  }
  if (input) {
    input.focus();
    input.select();
  }
}

export function renderLockScreen({ container, handlers }) {
  if (!container) return null;

  const backdrop = el('div', { className: 'gate-backdrop', ariaHidden: 'true' });

  // 1. Local Session Token Auth Card
  const webTokenInput = el('input', {
    id: 'web-token',
    name: 'token',
    type: 'password',
    autocomplete: 'off',
    required: true,
    placeholder: 'Paste LOCKFAST_WEB_TOKEN',
  });
  const authError = el('p', { id: 'auth-error', className: 'form-error', role: 'alert', hidden: true });
  const authSubmitBtn = el('button', { type: 'submit', id: 'auth-submit-btn', className: 'btn btn-primary btn-lg' }, 'Authenticate Tab');

  const tokenForm = el(
    'form',
    {
      id: 'token-form',
      className: 'stack',
      onSubmit: async (e) => {
        e.preventDefault();
        authError.hidden = true;
        authSubmitBtn.disabled = true;
        try {
          await handlers.onAuthenticate(webTokenInput.value.trim());
          webTokenInput.value = '';
        } catch (err) {
          authError.textContent = err.message || 'Authentication failed';
          authError.hidden = false;
        } finally {
          authSubmitBtn.disabled = false;
        }
      },
    },
    el(
      'div',
      { className: 'field' },
      el('label', { htmlFor: 'web-token' }, 'Local Access Token'),
      webTokenInput,
    ),
    authError,
    authSubmitBtn,
  );

  const authSection = el(
    'section',
    { id: 'auth-section', className: 'gate-card gate-card-minimal', hidden: true, ariaLabelledby: 'auth-heading' },
    el(
      'div',
      { className: 'gate-brand-centered' },
      buildBrandEmblem(),
      el('h1', { id: 'auth-heading' }, 'Lockfast Web'),
      el('p', { className: 'muted' }, 'Paste local token from ~/.config/lockfast-web.env'),
    ),
    tokenForm,
  );

  // 2. First-Run Create Vault Card
  const createVaultPath = el('p', { id: 'create-vault-path', className: 'vault-path-chip' });
  const createPassword = el('input', {
    id: 'create-password',
    name: 'password',
    type: 'password',
    minlength: '8',
    maxlength: '255',
    autocomplete: 'new-password',
    ariaDescribedby: 'create-pw-hint',
    required: true,
    placeholder: 'Minimum 8 characters',
  });
  const createPwToggle = el(
    'button',
    {
      type: 'button',
      id: 'create-pw-toggle',
      className: 'btn-icon',
      ariaPressed: 'false',
      ariaLabel: 'Show master password',
      onClick: () => {
        const showing = createPassword.type === 'text';
        createPassword.type = showing ? 'password' : 'text';
        createPwToggle.setAttribute('aria-pressed', showing ? 'false' : 'true');
        createPwToggle.setAttribute('aria-label', showing ? 'Show master password' : 'Hide master password');
        createPwToggle.replaceChildren(inlineSvgIcon(showing ? 'eye' : 'eye-off', 'ico ico-sm'));
      },
    },
    inlineSvgIcon('eye', 'ico ico-sm'),
  );
  const createStrengthBar = el('div', { id: 'create-strength-bar', className: 'strength-bar' });
  const createStrengthLabel = el('span', { id: 'create-strength-label', className: 'field-hint' });

  createPassword.addEventListener('input', () => {
    const s = estimatePasswordStrength(createPassword.value);
    createStrengthBar.style.setProperty('--pw-pct', `${s.pct}%`);
    createStrengthBar.style.setProperty('--pw-bar-color', s.color);
    createStrengthLabel.textContent = createPassword.value
      ? `Strength: ${s.tier.toUpperCase()} (${s.bits} bits)`
      : '';
  });

  const createConfirm = el('input', {
    id: 'create-confirm',
    name: 'confirm',
    type: 'password',
    minlength: '8',
    maxlength: '255',
    autocomplete: 'new-password',
    required: true,
    placeholder: 'Re-enter master password',
  });
  const createError = el('p', { id: 'create-error', className: 'form-error', role: 'alert', hidden: true });
  const createSubmitBtn = el('button', { type: 'submit', id: 'create-submit-btn', className: 'btn btn-primary btn-lg' }, 'Create & Unlock Vault');

  const createForm = el(
    'form',
    {
      id: 'create-form',
      className: 'stack',
      onSubmit: async (e) => {
        e.preventDefault();
        createError.hidden = true;
        if (createPassword.value !== createConfirm.value) {
          createError.textContent = 'Master passwords do not match.';
          createError.hidden = false;
          return;
        }
        createSubmitBtn.disabled = true;
        try {
          await handlers.onCreateVault(createPassword.value);
          createPassword.value = '';
          createConfirm.value = '';
          createStrengthBar.style.setProperty('--pw-pct', '0%');
          createStrengthLabel.textContent = '';
        } catch (err) {
          createError.textContent = err.message || 'Vault creation failed';
          createError.hidden = false;
        } finally {
          createSubmitBtn.disabled = false;
        }
      },
    },
    el(
      'div',
      { className: 'field' },
      el('label', { htmlFor: 'create-password' }, 'Master Password'),
      el('span', { id: 'create-pw-hint', className: 'field-hint' }, 'Used to derive your Argon2id KEK locally in C11.'),
      el('div', { className: 'input-with-actions' }, createPassword, createPwToggle),
      el('div', { className: 'strength-meter', ariaHidden: 'true' }, createStrengthBar),
      createStrengthLabel,
    ),
    el(
      'div',
      { className: 'field' },
      el('label', { htmlFor: 'create-confirm' }, 'Confirm Master Password'),
      createConfirm,
    ),
    createError,
    createSubmitBtn,
  );

  const createSection = el(
    'section',
    { id: 'create-section', className: 'gate-card gate-card-minimal', hidden: true, ariaLabelledby: 'create-heading' },
    el(
      'div',
      { className: 'gate-brand-centered' },
      buildBrandEmblem(),
      el('h1', { id: 'create-heading' }, 'Create Your Vault'),
      el('p', { className: 'muted' }, 'Argon2id + XChaCha20-Poly1305 · Pure C11'),
      createVaultPath,
    ),
    createForm,
  );

  // 3. 1Password 8 Unlock Card + Inline Shamir Recovery Toggle
  const unlockAgentBadge = el('span', { id: 'unlock-agent-badge', className: 'status-chip', dataset: { state: 'locked' } }, 'Checking agent…');
  const unlockVaultPath = el('span', { id: 'unlock-vault-path', className: 'vault-path-chip' });

  const masterPassword = el('input', {
    id: 'master-password',
    name: 'password',
    type: 'password',
    className: 'unlock-pill-input',
    autocomplete: 'current-password',
    enterkeyhint: 'go',
    required: true,
    placeholder: 'Master password',
  });

  const toggleMasterBtn = el(
    'button',
    {
      type: 'button',
      id: 'toggle-master-btn',
      className: 'unlock-eye-btn',
      ariaPressed: 'false',
      ariaLabel: 'Show master password',
      onClick: () => {
        const showing = masterPassword.type === 'text';
        masterPassword.type = showing ? 'password' : 'text';
        toggleMasterBtn.setAttribute('aria-pressed', showing ? 'false' : 'true');
        toggleMasterBtn.setAttribute('aria-label', showing ? 'Show master password' : 'Hide master password');
        toggleMasterBtn.replaceChildren(inlineSvgIcon(showing ? 'eye' : 'eye-off', 'ico ico-sm'));
      },
    },
    inlineSvgIcon('eye', 'ico ico-sm'),
  );

  const unlockSubmitBtn = el(
    'button',
    {
      type: 'submit',
      id: 'unlock-submit-btn',
      className: 'unlock-arrow-btn',
      ariaLabel: 'Unlock vault',
      title: 'Unlock',
    },
    inlineSvgIcon('arrow-right', 'ico ico-sm'),
  );

  const unlockPillGroup = el(
    'div',
    { id: 'unlock-pill-group', className: 'unlock-pill-group' },
    masterPassword,
    toggleMasterBtn,
    unlockSubmitBtn,
  );

  const unlockError = el('p', { id: 'unlock-error', className: 'form-error unlock-error-msg', role: 'alert', hidden: true });

  masterPassword.addEventListener('input', () => {
    if (!unlockError.hidden) unlockError.hidden = true;
    unlockPillGroup.classList.remove('is-shaking');
  });

  const recoverSharesInput = el('textarea', {
    id: 'recover-shares-input',
    rows: '3',
    required: true,
    placeholder: 'LOCKFAST-R1-... or M LOCKFAST-S1-... shares (one per line)',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
  });
  const recoverNewPw = el('input', {
    id: 'recover-new-pw',
    type: 'password',
    minlength: '8',
    maxlength: '255',
    autocomplete: 'new-password',
    required: true,
    placeholder: 'New master password (min 8 chars)',
  });
  const recoverConfirmPw = el('input', {
    id: 'recover-confirm-pw',
    type: 'password',
    minlength: '8',
    maxlength: '255',
    autocomplete: 'new-password',
    required: true,
    placeholder: 'Confirm new master password',
  });
  const recoverError = el('p', { id: 'recover-error', className: 'form-error', role: 'alert', hidden: true });
  const recoverSubmitBtn = el('button', { type: 'submit', id: 'recover-submit-btn', className: 'btn btn-primary btn-sm' }, 'Reset Password & Unlock');

  const recoverForm = el(
    'form',
    {
      id: 'recover-form',
      className: 'stack recover-form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        recoverError.hidden = true;
        if (recoverNewPw.value !== recoverConfirmPw.value) {
          recoverError.textContent = 'New passwords do not match.';
          recoverError.hidden = false;
          return;
        }
        const shares = recoverSharesInput.value
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        if (shares.length === 0) {
          recoverError.textContent = 'Paste 1 recovery key or M Shamir shares.';
          recoverError.hidden = false;
          return;
        }
        recoverSubmitBtn.disabled = true;
        try {
          await handlers.onRecoverVault(shares, recoverNewPw.value);
          recoverForm.reset();
        } catch (err) {
          recoverError.textContent = err.message || 'Recovery failed';
          recoverError.hidden = false;
        } finally {
          recoverSubmitBtn.disabled = false;
        }
      },
    },
    el(
      'div',
      { className: 'field' },
      el('label', { htmlFor: 'recover-shares-input' }, 'Emergency Recovery Key or Shamir Shares'),
      recoverSharesInput,
    ),
    el(
      'div',
      { className: 'field' },
      el('label', { htmlFor: 'recover-new-pw' }, 'New Master Password'),
      recoverNewPw,
    ),
    el(
      'div',
      { className: 'field' },
      el('label', { htmlFor: 'recover-confirm-pw' }, 'Confirm Password'),
      recoverConfirmPw,
    ),
    recoverError,
    recoverSubmitBtn,
  );

  const recoverPanel = el('div', { id: 'recover-panel', className: 'gate-recover-panel', hidden: true }, recoverForm);

  const openRecoverBtn = el(
    'button',
    {
      type: 'button',
      id: 'open-recover-btn',
      className: 'gate-recover-toggle',
      ariaExpanded: 'false',
      ariaControls: 'recover-panel',
      onClick: () => {
        const nextOpen = recoverPanel.hidden;
        recoverPanel.hidden = !nextOpen;
        openRecoverBtn.setAttribute('aria-expanded', nextOpen ? 'true' : 'false');
        if (nextOpen) {
          recoverError.hidden = true;
          recoverSharesInput.focus();
        }
      },
    },
    inlineSvgIcon('lifebuoy', 'ico ico-xs'),
    el('span', null, 'Forgot password? Recover with Emergency Kit'),
  );

  const refs = {
    authSection,
    createSection,
    unlockSection: null,
    createVaultPath,
    createPassword,
    unlockAgentBadge,
    unlockVaultPath,
    masterPassword,
    unlockPillGroup,
    unlockError,
    webTokenInput,
    recoverPanel,
    openRecoverBtn,
    recoverError,
  };

  const unlockForm = el(
    'form',
    {
      id: 'unlock-form',
      className: 'unlock-form-pill-wrap',
      onSubmit: async (e) => {
        e.preventDefault();
        unlockError.hidden = true;
        unlockSubmitBtn.disabled = true;
        try {
          await handlers.onUnlockVault(masterPassword.value);
          masterPassword.value = '';
        } catch (err) {
          unlockError.textContent = err.message || 'Incorrect master password';
          unlockError.hidden = false;
          triggerUnlockShake(refs);
        } finally {
          unlockSubmitBtn.disabled = false;
        }
      },
    },
    el('label', { htmlFor: 'master-password', className: 'visually-hidden' }, 'Master Password'),
    unlockPillGroup,
    unlockError,
  );

  const unlockSection = el(
    'section',
    { id: 'unlock-section', className: 'gate-card gate-card-minimal gate-card-unlock', hidden: true, ariaLabelledby: 'unlock-heading' },
    el(
      'div',
      { className: 'gate-brand-centered' },
      buildBrandEmblem(),
      el('h1', { id: 'unlock-heading' }, 'Personal Vault'),
      el('p', { className: 'muted' }, 'Enter master password to unlock'),
    ),
    unlockForm,
    el('div', { className: 'gate-status-row gate-status-subtle' }, unlockAgentBadge, unlockVaultPath),
    el('div', { className: 'gate-recover-wrap' }, openRecoverBtn, recoverPanel),
  );

  refs.unlockSection = unlockSection;

  clear(container);
  mount(container, backdrop, authSection, createSection, unlockSection);

  return refs;
}
