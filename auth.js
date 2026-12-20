const AUTH_SESSION_KEY = 'auxiliar_session';

function getAuthSession() {
    try {
        const raw = localStorage.getItem(AUTH_SESSION_KEY);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        // Suporta tanto resposta direta do GoTrue quanto { session: ... }
        const session = parsed?.access_token ? parsed : (parsed?.session || null);
        if (!session?.access_token) return null;
        return session;
    } catch {
        localStorage.removeItem(AUTH_SESSION_KEY);
        return null;
    }
}

function setAuthSession(session) {
    if (!session) {
        localStorage.removeItem(AUTH_SESSION_KEY);
        return;
    }
    const normalized = session?.access_token ? session : (session?.session || null);
    if (!normalized?.access_token) {
        localStorage.removeItem(AUTH_SESSION_KEY);
        return;
    }
    localStorage.setItem(AUTH_SESSION_KEY, JSON.stringify(normalized));
}

async function authRequest(path, payload) {
    if (typeof CONFIG === 'undefined' || !CONFIG.SUPABASE_URL || !CONFIG.SUPABASE_KEY) {
        throw new Error('Configuração do Supabase não carregada.');
    }

    const baseUrl = typeof getSupabaseRootUrl === 'function'
        ? getSupabaseRootUrl()
        : CONFIG.SUPABASE_URL.replace(/\/rest\/v1\/?$/, '');

    const res = await fetch(`${baseUrl}/auth/v1/${path}`, {
        method: 'POST',
        headers: {
            'apikey': CONFIG.SUPABASE_KEY,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(payload)
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
        const msg =
            data?.msg ||
            data?.error_description ||
            data?.message ||
            `Erro de autenticação (${res.status})`;
        throw new Error(msg);
    }
    return data;
}

async function loginUsuario(email, password) {
    const data = await authRequest('token?grant_type=password', {
        email: String(email || '').trim(),
        password
    });

    const session = data?.access_token ? data : (data?.session || null);
    if (!session?.access_token) {
        throw new Error('Resposta de login sem access_token.');
    }
    setAuthSession(session);
    return session;
}

async function cadastrarUsuario(email, password, metadata = {}) {
    const data = await authRequest('signup', {
        email: String(email || '').trim(),
        password,
        data: metadata
    });

    const session = data?.access_token ? data : (data?.session || null);
    if (session?.access_token) {
        setAuthSession(session);
    }
    return data;
}

function sairUsuario() {
    setAuthSession(null);
}

function obterSessaoAtual() {
    return getAuthSession();
}

function sessaoEstaPertoDeExpirar(session, margemSegundos = 60) {
    const exp = Number(session?.expires_at || 0);
    if (!exp) return false;
    const agoraSeg = Math.floor(Date.now() / 1000);
    return exp - agoraSeg <= margemSegundos;
}

async function renovarSessaoSePreciso() {
    const atual = getAuthSession();
    if (!atual?.access_token) return null;

    if (!sessaoEstaPertoDeExpirar(atual, 60) || !atual.refresh_token) {
        return atual;
    }

    try {
        const renovada = await authRequest('token?grant_type=refresh_token', {
            refresh_token: atual.refresh_token
        });
        const merged = {
            ...atual,
            ...renovada,
            user: renovada?.user || atual.user
        };
        setAuthSession(merged);
        return merged;
    } catch {
        // Não derruba a sessão em falha transitória de rede/CORS
        return atual;
    }
}

function exigirLogin(redirectPath = 'login/') {
    const sessao = getAuthSession();
    if (!sessao?.access_token) {
        const atual = window.location.pathname || '';
        const alvo = redirectPath.replace(/\/?$/, '/');
        if (!atual.endsWith(alvo) && !atual.includes('/login')) {
            window.location.replace(redirectPath);
        }
        return null;
    }
    return sessao;
}
