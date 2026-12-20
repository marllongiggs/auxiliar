const CONFIG = {
    SUPABASE_URL: 'https://piuezxqbuguihndehkbl.supabase.co/rest/v1',
    SUPABASE_KEY: 'sb_publishable_8wahjKOIx2wXlvozVcgAfg_sx6tZAXR',
    GEMINI_ENDPOINT: 'https://generativelanguage.googleapis.com/v1beta/interactions',
    GEMINI_MODEL: 'gemini-4-hydrogen'
};

// Requisição genérica para o Supabase REST API
async function supabaseFetch(endpoint, options = {}) {
    const headers = {
        'apikey': CONFIG.SUPABASE_KEY,
        'Authorization': `Bearer ${CONFIG.SUPABASE_KEY}`,
        'Content-Type': 'application/json',
        'Prefer': 'return=representation',
        ...(options.headers || {})
    };
    const res = await fetch(`${CONFIG.SUPABASE_URL}/${endpoint}`, {
        ...options,
        headers
    });
    if (!res.ok) {
        const err = await res.text();
        throw new Error(`Erro Supabase (${res.status}): ${err}`);
    }
    if (res.status === 204) return null;
    return res.json();
}

// Chave da API Google salva apenas no navegador do seu aparelho
function getGeminiKey() {
    return localStorage.getItem('auxiliar_gemini_key') || '';
}

function setGeminiKey(key) {
    localStorage.setItem('auxiliar_gemini_key', key.trim());
}

// Atalho WhatsApp
function abrirWhatsApp(texto) {
    const url = `https://api.whatsapp.com/send?text=${encodeURIComponent(texto)}`;
    window.open(url, '_blank');
}

// Formatar data/hora local
function agoraBR() {
    const d = new Date();
    return d.toLocaleDateString('pt-BR') + ' às ' + d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
}

