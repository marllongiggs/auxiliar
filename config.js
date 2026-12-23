const CONFIG = {
    SUPABASE_URL: 'https://piuezxqbuguihndehkbl.supabase.co/rest/v1',
    SUPABASE_KEY: 'sb_publishable_8wahjKOIx2wXlvozVcgAfg_sx6tZAXR'
};

// Fonte de dados secundária: projeto "novosicop" (Postos e Rondas por GPS)
const NOVOSICOP_CONFIG = {
    SUPABASE_URL: 'https://ebtejobtxpxdwebifjvs.supabase.co/rest/v1',
    SUPABASE_KEY: 'sb_publishable_3cWJGpEu8ubC6JXsnIMO1g_z75tvsPW'
};

// Retorna a URL raiz do projeto Supabase (sem /rest/v1)
function getSupabaseRootUrl() {
    return CONFIG.SUPABASE_URL.replace(/\/rest\/v1\/?$/, '');
}

// Sessão de autenticação do Supabase (salva no aparelho)
function getAuthSession() {
    try {
        return JSON.parse(localStorage.getItem('auxiliar_session') || 'null');
    } catch {
        localStorage.removeItem('auxiliar_session');
        return null;
    }
}

function setAuthSession(session) {
    if (!session) {
        localStorage.removeItem('auxiliar_session');
        return;
    }
    localStorage.setItem('auxiliar_session', JSON.stringify(session));
}

// Renova automaticamente o access_token usando o refresh_token quando estiver perto de vencer
async function renovarSessaoSePreciso() {
    const sessao = getAuthSession();
    if (!sessao?.refresh_token) return sessao;

    const agoraSeg = Math.floor(Date.now() / 1000);
    const expiraEm = Number(sessao.expires_at || 0);
    if (expiraEm && expiraEm - agoraSeg > 120) {
        return sessao;
    }

    const baseUrl = getSupabaseRootUrl();
    const res = await fetch(`${baseUrl}/auth/v1/token?grant_type=refresh_token`, {
        method: 'POST',
        headers: {
            'apikey': CONFIG.SUPABASE_KEY,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({ refresh_token: sessao.refresh_token })
    });

    if (!res.ok) {
        setAuthSession(null);
        return null;
    }

    const dados = await res.json().catch(() => null);
    if (!dados?.access_token) {
        setAuthSession(null);
        return null;
    }

    const novaSessao = {
        ...sessao,
        ...dados,
        refresh_token: dados.refresh_token || sessao.refresh_token
    };
    setAuthSession(novaSessao);
    return novaSessao;
}

// Requisição genérica para o Supabase REST API (projeto principal)
async function supabaseFetch(endpoint, options = {}) {
    const cleanEndpoint = String(endpoint || '').replace(/^\/+/, '');
    const headers = {
        'apikey': CONFIG.SUPABASE_KEY,
        'Content-Type': 'application/json',
        'Prefer': 'return=representation',
        ...(options.headers || {})
    };

    const sessao = await renovarSessaoSePreciso();
    if (!headers.Authorization && sessao?.access_token) {
        headers.Authorization = `Bearer ${sessao.access_token}`;
    } else if (!headers.Authorization && CONFIG.SUPABASE_KEY.startsWith('eyJ')) {
        headers.Authorization = `Bearer ${CONFIG.SUPABASE_KEY}`;
    }

    const res = await fetch(`${CONFIG.SUPABASE_URL}/${cleanEndpoint}`, {
        ...options,
        headers
    });

    if (!res.ok) {
        const err = await res.text();
        throw new Error(`Erro Supabase (${res.status}): ${err}`);
    }
    if (res.status === 204) return null;

    const text = await res.text();
    return text ? JSON.parse(text) : null;
}

// Requisição REST exclusiva para o projeto "novosicop" (postos e rondas)
async function novosicopFetch(endpoint, options = {}) {
    const cleanEndpoint = String(endpoint || '').replace(/^\/+/, '');
    const baseUrl = NOVOSICOP_CONFIG.SUPABASE_URL.replace(/\/+$/, '');
    const headers = {
        'apikey': NOVOSICOP_CONFIG.SUPABASE_KEY,
        'Authorization': `Bearer ${NOVOSICOP_CONFIG.SUPABASE_KEY}`,
        'Content-Type': 'application/json',
        ...(options.headers || {})
    };

    const res = await fetch(`${baseUrl}/${cleanEndpoint}`, {
        ...options,
        headers
    });

    if (!res.ok) {
        const err = await res.text();
        throw new Error(`Erro novosicop (${res.status}): ${err}`);
    }
    if (res.status === 204) return null;

    const text = await res.text();
    return text ? JSON.parse(text) : null;
}

// Atalho WhatsApp com fallback para bloqueio de pop-up no celular
function abrirWhatsApp(texto) {
    const url = `https://api.whatsapp.com/send?text=${encodeURIComponent(texto)}`;
    const janela = window.open(url, '_blank', 'noopener,noreferrer');
    if (!janela) {
        window.location.href = url;
    }
}

// Formatar data/hora local
function agoraBR() {
    const d = new Date();
    return (
        d.toLocaleDateString('pt-BR') +
        ' às ' +
        d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })
    );
}
