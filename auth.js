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

    if (typeof setAuthSession === 'function') {
        setAuthSession(data);
    } else {
        localStorage.setItem('auxiliar_session', JSON.stringify(data));
    }
    return data;
}

async function cadastrarUsuario(email, password, metadata = {}) {
    const data = await authRequest('signup', {
        email: String(email || '').trim(),
        password,
        data: metadata
    });

    if (data?.access_token) {
        if (typeof setAuthSession === 'function') {
            setAuthSession(data);
        } else {
            localStorage.setItem('auxiliar_session', JSON.stringify(data));
        }
    }
    return data;
}

function sairUsuario() {
    if (typeof setAuthSession === 'function') {
        setAuthSession(null);
    } else {
        localStorage.removeItem('auxiliar_session');
    }
}

function obterSessaoAtual() {
    if (typeof getAuthSession === 'function') {
        return getAuthSession();
    }
    try {
        return JSON.parse(localStorage.getItem('auxiliar_session') || 'null');
    } catch {
        localStorage.removeItem('auxiliar_session');
        return null;
    }
}

function exigirLogin(redirectPath = 'login/') {
    const sessao = obterSessaoAtual();
    if (!sessao?.access_token) {
        window.location.href = redirectPath;
        return null;
    }
    return sessao;
}
