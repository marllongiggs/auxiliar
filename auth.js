// auth.js — Autenticação Supabase + Trava de Operador Autorizado (GCM) + Biometria (WebAuthn)

const AUTH_STORAGE_KEY = 'auxiliar_auth_session';
const BIO_STORAGE_KEY = 'auxiliar_bio_cred';
const ADMIN_EMAILS = ['marllon.giggs@gmail.com'];

function getSupabaseRootUrl() {
    const raw = (typeof CONFIG !== 'undefined' && CONFIG.SUPABASE_URL) ? CONFIG.SUPABASE_URL : '';
    return raw.replace(/\/rest\/v1\/?$/i, '').replace(/\/+$/, '');
}

function getSupabaseRestUrl() {
    const root = getSupabaseRootUrl();
    return root ? `${root}/rest/v1` : '';
}

function getAuthSession() {
    try {
        const raw = localStorage.getItem(AUTH_STORAGE_KEY);
        if (!raw) return null;
        const session = JSON.parse(raw);
        if (!session || !session.access_token) return null;
        return session;
    } catch {
        localStorage.removeItem(AUTH_STORAGE_KEY);
        return null;
    }
}

function salvarAuthSession(session) {
    if (!session || !session.access_token) {
        localStorage.removeItem(AUTH_STORAGE_KEY);
        return;
    }
    const expiresAt = session.expires_at
        ? Number(session.expires_at)
        : Math.floor(Date.now() / 1000) + Number(session.expires_in || 3600);

    localStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify({
        ...session,
        expires_at: expiresAt
    }));
}

function setAuthSession(session) {
    salvarAuthSession(session);
}

function limparSessaoLocal() {
    localStorage.removeItem(AUTH_STORAGE_KEY);
}

function isEmailAdmin(email) {
    return ADMIN_EMAILS.includes(String(email || '').trim().toLowerCase());
}

function isCurrentUserAdmin() {
    const session = getAuthSession();
    return isEmailAdmin(session?.user?.email);
}

// =========================================================
// BIOMETRIA (WEBAUTHN / DIGITAL / FACE ID)
// =========================================================

function bufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBuffer(base64url) {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = '='.repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(base64 + pad);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}

function getBioData() {
    try {
        const raw = localStorage.getItem(BIO_STORAGE_KEY);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        if (!parsed?.credentialId || !parsed?.refresh_token) return null;
        return parsed;
    } catch {
        localStorage.removeItem(BIO_STORAGE_KEY);
        return null;
    }
}

function removerBiometriaLocal() {
    localStorage.removeItem(BIO_STORAGE_KEY);
}

async function suportaBiometriaNoAparelho() {
    if (!window.PublicKeyCredential || !navigator.credentials) return false;
    try {
        return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    } catch {
        return false;
    }
}

async function ativarBiometriaUsuario(session) {
    const sessaoValida = session || getAuthSession();
    if (!sessaoValida?.refresh_token || !sessaoValida?.user?.email) {
        throw new Error('Faça login com e-mail e senha antes de ativar a digital.');
    }

    const disponivel = await suportaBiometriaNoAparelho();
    if (!disponivel) {
        throw new Error('Este aparelho ou navegador não possui leitor biométrico disponível.');
    }

    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const userId = new TextEncoder().encode(sessaoValida.user.id || sessaoValida.user.email);

    const cred = await navigator.credentials.create({
        publicKey: {
            challenge,
            rp: {
                name: 'Auxiliar Operacional'
            },
            user: {
                id: userId,
                name: sessaoValida.user.email,
                displayName: sessaoValida.user.user_metadata?.nome_guerra || sessaoValida.user.email
            },
            pubKeyCredParams: [
                { type: 'public-key', alg: -7 },  // ES256
                { type: 'public-key', alg: -257 } // RS256
            ],
            authenticatorSelection: {
                authenticatorAttachment: 'platform',
                userVerification: 'required',
                residentKey: 'preferred'
            },
            timeout: 60000,
            attestation: 'none'
        }
    });

    if (!cred || !cred.rawId) {
        throw new Error('Não foi possível registrar a digital.');
    }

    const bioData = {
        credentialId: bufferToBase64Url(cred.rawId),
        email: sessaoValida.user.email,
        refresh_token: sessaoValida.refresh_token,
        ativoEm: new Date().toISOString()
    };

    localStorage.setItem(BIO_STORAGE_KEY, JSON.stringify(bioData));
    return bioData;
}

async function loginComBiometria() {
    const bio = getBioData();
    if (!bio) {
        throw new Error('Nenhuma digital ativada neste celular. Entre com e-mail e senha primeiro.');
    }

    const disponivel = await suportaBiometriaNoAparelho();
    if (!disponivel) {
        throw new Error('Leitor biométrico indisponível neste aparelho.');
    }

    const challenge = crypto.getRandomValues(new Uint8Array(32));

    const assertion = await navigator.credentials.get({
        publicKey: {
            challenge,
            allowCredentials: [
                {
                    type: 'public-key',
                    id: base64UrlToBuffer(bio.credentialId)
                }
            ],
            userVerification: 'required',
            timeout: 60000
        }
    });

    if (!assertion) {
        throw new Error('Autenticação biométrica cancelada.');
    }

    // Renova a sessão no Supabase usando o refresh_token vinculado à digital
    const res = await fetch(`${getSupabaseRootUrl()}/auth/v1/token?grant_type=refresh_token`, {
        method: 'POST',
        headers: {
            'apikey': CONFIG.SUPABASE_KEY,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({ refresh_token: bio.refresh_token })
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data?.access_token) {
        removerBiometriaLocal();
        throw new Error('Sua credencial expirou. Entre com e-mail e senha para reativar a digital.');
    }

    // Revalida whitelist de operadores autorizados
    const autorizado = await verificarOperadorAutorizado(data);
    if (!autorizado) {
        limparSessaoLocal();
        removerBiometriaLocal();
        throw new Error('Acesso restrito a operadores autorizados da GCM. Sua conta não está ativa na lista de acesso.');
    }

    salvarAuthSession(data);

    // Atualiza refresh_token salvo para o próximo login biométrico
    if (data.refresh_token) {
        localStorage.setItem(BIO_STORAGE_KEY, JSON.stringify({
            ...bio,
            refresh_token: data.refresh_token
        }));
    }

    return getAuthSession();
}

// =========================================================
// AUTENTICAÇÃO PADRÃO SUPABASE
// =========================================================

async function loginUsuario(email, password) {
    const emailNorm = String(email || '').trim().toLowerCase();
    const senha = String(password || '');
    if (!emailNorm || !senha) {
        throw new Error('Informe e-mail e senha.');
    }

    const res = await fetch(`${getSupabaseRootUrl()}/auth/v1/token?grant_type=password`, {
        method: 'POST',
        headers: {
            'apikey': CONFIG.SUPABASE_KEY,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({ email: emailNorm, password: senha })
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data?.access_token) {
        throw new Error(data?.error_description || data?.msg || data?.message || 'E-mail ou senha inválidos.');
    }

    // Valida whitelist antes de liberar o acesso
    const autorizado = await verificarOperadorAutorizado(data);
    if (!autorizado) {
        limparSessaoLocal();
        throw new Error('Acesso restrito a operadores autorizados da GCM. Sua conta não está ativa na lista de acesso.');
    }

    salvarAuthSession(data);

    // Mantém refresh_token da biometria sincronizado se o mesmo usuário já tiver digital ativa
    const bio = getBioData();
    if (bio && String(bio.email || '').toLowerCase() === emailNorm && data.refresh_token) {
        localStorage.setItem(BIO_STORAGE_KEY, JSON.stringify({
            ...bio,
            refresh_token: data.refresh_token
        }));
    }

    return getAuthSession();
}

async function cadastrarUsuario(email, password) {
    const emailNorm = String(email || '').trim().toLowerCase();
    const senha = String(password || '');
    if (!emailNorm || !senha) {
        throw new Error('Informe e-mail e senha.');
    }

    const res = await fetch(`${getSupabaseRootUrl()}/auth/v1/signup`, {
        method: 'POST',
        headers: {
            'apikey': CONFIG.SUPABASE_KEY,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({ email: emailNorm, password: senha })
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
        throw new Error(data?.error_description || data?.msg || data?.message || 'Não foi possível criar a conta.');
    }

    return data;
}

async function fazerLogout(redirectUrl = '../login/', mensagem = '') {
    const session = getAuthSession();
    try {
        if (session?.access_token && typeof CONFIG !== 'undefined') {
            await fetch(`${getSupabaseRootUrl()}/auth/v1/logout`, {
                method: 'POST',
                headers: {
                    'apikey': CONFIG.SUPABASE_KEY,
                    'Authorization': `Bearer ${session.access_token}`
                }
            });
        }
    } catch {
        // segue com limpeza local mesmo offline
    } finally {
        limparSessaoLocal();
        if (mensagem) alert(mensagem);
        if (redirectUrl) window.location.href = redirectUrl;
    }
}

async function renovarSessaoSePreciso() {
    const session = getAuthSession();
    if (!session) return null;

    const agoraSeg = Math.floor(Date.now() / 1000);
    const expiraEm = Number(session.expires_at || 0);

    // Ainda válido por mais de 2 minutos
    if (expiraEm > agoraSeg + 120) {
        return session;
    }

    if (!session.refresh_token || typeof CONFIG === 'undefined') {
        return session;
    }

    try {
        const res = await fetch(`${getSupabaseRootUrl()}/auth/v1/token?grant_type=refresh_token`, {
            method: 'POST',
            headers: {
                'apikey': CONFIG.SUPABASE_KEY,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ refresh_token: session.refresh_token })
        });

        if (!res.ok) {
            limparSessaoLocal();
            return null;
        }

        const novaSessao = await res.json();
        if (!novaSessao?.access_token) {
            limparSessaoLocal();
            return null;
        }

        salvarAuthSession(novaSessao);

        const bio = getBioData();
        if (bio && String(bio.email || '').toLowerCase() === String(novaSessao.user?.email || '').toLowerCase() && novaSessao.refresh_token) {
            localStorage.setItem(BIO_STORAGE_KEY, JSON.stringify({
                ...bio,
                refresh_token: novaSessao.refresh_token
            }));
        }

        return getAuthSession();
    } catch {
        return session;
    }
}

async function verificarOperadorAutorizado(session) {
    const email = String(session?.user?.email || '').trim().toLowerCase();
    if (!email) return false;

    // Admin sempre liberado
    if (isEmailAdmin(email)) return true;

    try {
        const url = `${getSupabaseRestUrl()}/operadores_autorizados?email=eq.${encodeURIComponent(email)}&ativo=eq.true&select=email,ativo,nome_assinatura&limit=1`;
        const res = await fetch(url, {
            method: 'GET',
            headers: {
                'apikey': CONFIG.SUPABASE_KEY,
                'Authorization': `Bearer ${session.access_token}`
            }
        });

        if (!res.ok) return false;
        const rows = await res.json();
        return Array.isArray(rows) && rows.length > 0;
    } catch {
        return false;
    }
}

function exigirLogin(loginPath = '../login/') {
    const session = getAuthSession();
    if (!session || !session.access_token) {
        window.location.href = loginPath;
        return null;
    }

    // Validação assíncrona em segundo plano (trava de whitelist + expiração)
    (async () => {
        const sessaoValida = await renovarSessaoSePreciso();
        if (!sessaoValida) {
            await fazerLogout(loginPath, 'Sua sessão expirou. Faça login novamente.');
            return;
        }

        const autorizado = await verificarOperadorAutorizado(sessaoValida);
        if (!autorizado) {
            await fazerLogout(
                loginPath,
                'Acesso restrito a operadores autorizados da GCM. Sua conta não está ativa na lista de acesso.'
            );
        }
    })();

    return session;
}

async function supabaseFetch(endpoint, options = {}) {
    const session = await renovarSessaoSePreciso();
    if (!session?.access_token) {
        throw new Error('Sessão inválida ou expirada. Faça login novamente.');
    }

    const base = getSupabaseRestUrl();
    const cleanEndpoint = String(endpoint || '').replace(/^\/+/, '');
    const headers = {
        'apikey': CONFIG.SUPABASE_KEY,
        'Authorization': `Bearer ${session.access_token}`,
        'Content-Type': 'application/json',
        ...(options.headers || {})
    };

    const res = await fetch(`${base}/${cleanEndpoint}`, {
        ...options,
        headers
    });

    if (!res.ok) {
        const errText = await res.text().catch(() => '');
        let msg = `Erro HTTP ${res.status}`;
        try {
            const parsed = JSON.parse(errText);
            msg = parsed.message || parsed.error_description || parsed.hint || msg;
        } catch {
            if (errText) msg = `${msg}: ${errText}`;
        }
        throw new Error(msg);
    }

    if (res.status === 204) return null;
    const text = await res.text();
    if (!text) return null;
    try {
        return JSON.parse(text);
    } catch {
        return text;
    }
}

function agoraBR() {
    return new Date().toLocaleString('pt-BR');
}

function abrirWhatsApp(texto) {
    const url = `https://wa.me/?text=${encodeURIComponent(String(texto || ''))}`;
    const win = window.open(url, '_blank', 'noopener,noreferrer');
    if (!win) {
        window.location.href = url;
    }
}
