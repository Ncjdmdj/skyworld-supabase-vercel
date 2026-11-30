# 3 edits to views/admin.html (copy your admin.html into views/ first)

## 1. Add inside <head>, after the tailwind <script>
<script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.45.4/dist/umd/supabase.js"></script>

## 2. Label text: replace "MP4/WEBM ≤80MB" with "MP4/WEBM ≤50MB"

## 3. In the uploadPhotoForm submit handler, replace the whole `try { ... await api('/api/admin/gallery', { method: 'POST', body: fd }); ...` body with:

try {
    const blob = await prepareImage(file);
    const ct = blob.type || file.type;
    const up = await api('/api/admin/gallery/upload-url', send('POST', { contentType: ct }));
    const client = supabase.createClient(up.url, up.anonKey);
    const r = await client.storage.from('gallery').uploadToSignedUrl(up.path, up.token, blob, { contentType: ct });
    if (r.error) throw new Error(r.error.message);
    await api('/api/admin/gallery', send('POST', {
        path: up.path,
        title: document.getElementById('photoTitle').value.trim(),
        badge: document.getElementById('photoBadge').value.trim(),
        desc: document.getElementById('photoDesc').value.trim()
    }));
    form.reset();
    gallery = await api('/api/gallery');
    renderUploadedPhotos();
} finally {
    btn.disabled = false;
    btn.innerHTML = oldHtml;
}
