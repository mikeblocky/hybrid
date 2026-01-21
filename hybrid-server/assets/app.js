import init, { generate_keys, encrypt_content, decrypt_content } from '/pkg/hybrid_wasm.js';

let uploadMode = 'text';
let selectedFile = null;

// Initialize WASM
async function initWasm() {
    await init();
    window.wasm = { generate_keys, encrypt_content, decrypt_content };
    console.log("WASM Initialized");
    const statusEl = document.querySelector('.status');
    if (statusEl) {
        statusEl.innerHTML += ' • <span style="color:#30d158; font-weight:bold;">WASM Ready</span>';
    }
}
initWasm();

// Make functions global for HTML onclick handlers
window.setUploadMode = function (mode) {
    uploadMode = mode;
    document.querySelectorAll('.tabs .tab').forEach(t => t.classList.remove('active'));
    event.target.classList.add('active');
    document.getElementById('upload-text-mode').classList.toggle('hidden', mode !== 'text');
    document.getElementById('upload-file-mode').classList.toggle('hidden', mode !== 'file');
}

window.handleFileSelect = function (input) {
    if (input.files.length > 0) {
        selectedFile = input.files[0];
        document.getElementById('up-file-name').innerText = selectedFile.name + ' (' + (selectedFile.size / 1024).toFixed(1) + ' KB)';
        input.parentElement.classList.add('has-file');
    }
}

window.loadKeyFile = function (input, targetId) {
    if (input.files.length > 0) {
        const file = input.files[0];
        const reader = new FileReader();
        reader.onload = (e) => {
            try {
                const content = e.target.result;
                JSON.parse(content); // Validate JSON
                document.getElementById(targetId).value = content;
                document.getElementById(targetId + '-name').innerText = 'Loaded: ' + file.name;
                document.getElementById(targetId + '-zone').classList.add('has-file');
            } catch (err) {
                document.getElementById(targetId + '-name').innerText = 'Error: Invalid JSON file';
            }
        };
        reader.readAsText(file);
    }
}

// Stats polling
async function fetchStats() {
    try {
        const r = await fetch('/api/stats');
        const d = await r.json();
        const hc = document.getElementById('hc');
        const cc = document.getElementById('cc');
        if (hc) hc.innerText = d.hybrid_count;
    } catch (e) { }
}
fetchStats(); setInterval(fetchStats, 3000);

function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result.split(',')[1]);
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });
}

window.generateKeys = async function () {
    if (!window.wasm) { alert("WASM not loaded yet"); return; }
    const name = document.getElementById('kg-name').value || 'user';
    const password = document.getElementById('kg-password').value;

    if (!password) { alert("Password is required for secure keystore"); return; }

    document.getElementById('kg-out').innerText = 'Generating secure identity (WASM)...';

    await new Promise(r => setTimeout(r, 10));

    try {
        const start = performance.now();
        // returns JSON: { keystore: ..., profile: ... }
        const respJson = window.wasm.generate_keys(name, password);
        const end = performance.now();

        const data = JSON.parse(respJson);

        console.log("%c--- KEY GENERATION LOG ---", "color: #30d158; font-weight: bold; font-size: 14px;");
        console.log("Generated Profile (Public):", data.profile);
        console.log("Generated Keystore (Private/Encrypted):", data.keystore);
        console.log("----------------------------");
        const keystoreBlob = new Blob([JSON.stringify(data.keystore, null, 2)], { type: "application/json" });
        const profileBlob = new Blob([JSON.stringify(data.profile, null, 2)], { type: "application/json" });

        const container = document.getElementById('key-download-area');
        container.innerHTML = '';

        // Styling for download links
        const style = 'display:block; padding:10px; background:#f5f5f7; border-radius:8px; text-decoration:none; color:#333; margin-bottom:8px; font-weight:500; text-align:center; border:1px solid #e1e1e1;';

        const ksLink = document.createElement('a');
        ksLink.href = URL.createObjectURL(keystoreBlob);
        ksLink.download = `${name}.keystore`;
        ksLink.innerText = `Download ${name}.keystore (Private)`;
        ksLink.style.cssText = style;
        container.appendChild(ksLink);

        const pfLink = document.createElement('a');
        pfLink.href = URL.createObjectURL(profileBlob);
        pfLink.download = `${name}.profile`;
        pfLink.innerText = `Download ${name}.profile (Public)`;
        pfLink.style.cssText = style;
        container.appendChild(pfLink);

        document.getElementById('kg-out').innerText = `Generated in ${(end - start).toFixed(2)}ms (Secure). Download your files to continue.`;
        document.getElementById('key-helper').classList.remove('hidden');

    } catch (e) {
        document.getElementById('kg-out').innerText = 'Error: ' + e.message;
        console.error(e);
    }
}

window.encryptUpload = async function () {
    if (!window.wasm) { alert("WASM not loaded yet"); return; }
    const out = document.getElementById('up-out');

    const recipientJson = document.getElementById('up-recipient').value;
    const keystoreJson = document.getElementById('up-sender').value;
    const password = document.getElementById('up-password').value;

    if (!recipientJson || !keystoreJson) {
        alert("Please upload both the Recipient Profile and your Keystore.");
        return;
    }
    if (!password) { alert("Password required"); return; }

    out.innerText = 'Encrypting client-side (WASM)...';
    await new Promise(r => setTimeout(r, 10));

    try {
        let content;
        if (uploadMode === 'file' && selectedFile) {
            // MAX SIZE CHECK: 50MB
            if (selectedFile.size > 50 * 1024 * 1024) {
                throw new Error("File too large. Max 50MB.");
            }
            content = await readFileAsBase64(selectedFile);
        } else {
            content = document.getElementById('up-content').value;
        }

        const start = performance.now();
        console.log("Attempting to unlock keystore with password...");

        // encrypt_content(content, keystoreStr, password, recipientProfileStr, isFile)
        const pkgJson = window.wasm.encrypt_content(
            content,
            keystoreJson,
            password,
            recipientJson,
            uploadMode === 'file'
        );
        console.log("Password Correct! Keystore unlocked.");
        const end = performance.now();

        out.innerText = `Encrypted in ${(end - start).toFixed(2)}ms. Uploading...`;

        const endpoint = '/upload';
        const pkg = JSON.parse(pkgJson);

        // Wrapper for filename preservation
        const payload = {
            package: pkg,
            filename: (uploadMode === 'file' && selectedFile) ? selectedFile.name : null
        };

        const r = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (!r.ok) {
            const txt = await r.text();
            throw new Error(`Server Error ${r.status}: ${txt}`);
        }

        const res = await r.json();

        let id = res;
        if (typeof res === 'object' && res.error) {
            throw new Error(res.error);
        } else if (typeof res === 'object' && res.id) {
            id = res.id;
        }

        out.innerText = `Success!\nID: ${id}\nEncryption (WASM): ${(end - start).toFixed(2)} ms`;
        document.getElementById('dl-id').value = id;
    } catch (e) {
        out.innerText = 'Error: ' + e.message;
        console.error(e);
    }
}

window.downloadDecrypt = async function () {
    if (!window.wasm) { alert("WASM not loaded yet"); return; }
    const out = document.getElementById('dl-out');
    const benchDiv = document.getElementById('dl-benchmark');

    const keystoreJson = document.getElementById('dl-receiver').value;
    const senderJson = document.getElementById('dl-sender').value;
    const password = document.getElementById('dl-password').value;

    if (!keystoreJson || !senderJson) {
        alert("Please upload your Keystore and the Sender Profile.");
        return;
    }
    if (!password) { alert("Password required"); return; }

    out.innerText = 'Downloading...';
    benchDiv.classList.add('hidden');

    try {
        const id = document.getElementById('dl-id').value;
        if (!id) throw new Error("File ID required");

        const endpoint = `/download/${id}`;

        const r = await fetch(endpoint);
        if (!r.ok) throw new Error("Download failed");

        // Optim: Get text directly
        const responseText = await r.text();

        let pkgJson;
        let originalFilename = `decrypted-${id}.bin`;

        try {
            // Try parsing as wrapper { package: ..., filename: ... }
            const wrapper = JSON.parse(responseText);
            // Check if it's the wrapper (has 'package' field)
            if (wrapper.package && wrapper.package.kem_ciphertext) {
                pkgJson = JSON.stringify(wrapper.package);
                if (wrapper.filename) {
                    originalFilename = wrapper.filename;
                }
            } else {
                // Fallback for old/legacy formats or direct package
                pkgJson = responseText;
            }
        } catch (e) {
            // If Text, treat as direct package
            pkgJson = responseText;
        }

        if (!senderJson) {
            alert("Please upload the SENDER'S .profile file!");
            return;
        }

        console.log("Using Sender Profile for Verification:", JSON.parse(senderJson).name);

        out.innerText = `Decrypting client-side (WASM)... Size: ${(pkgJson.length / 1024 / 1024).toFixed(2)} MB`;
        await new Promise(r => setTimeout(r, 50)); // Give UI time to update

        const start = performance.now();
        console.log("Attempting to unlock keystore to decrypt file...");

        // decrypt_content(pkgJson, keystore, password, senderProfile)
        const plaintextBytes = window.wasm.decrypt_content(
            pkgJson,
            keystoreJson,
            password,
            senderJson
        );
        console.log("Password Correct! File Decrypted.");
        const end = performance.now();

        // Avoid freezing UI with huge text
        if (plaintextBytes.length > 1000) { // If > 1KB, treat as file download
            const blob = new Blob([plaintextBytes], { type: "application/octet-stream" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = originalFilename; // Use restored filename
            a.innerText = `Download ${originalFilename}`;
            a.style.display = "block";
            a.style.marginTop = "10px";
            a.style.fontWeight = "bold";
            out.innerText = `Decrypted in ${(end - start).toFixed(2)} ms. Large content detected.`;
            out.appendChild(a);

            // Auto click to prompt save
            // a.click(); 
        } else {
            const decoder = new TextDecoder();
            const text = decoder.decode(plaintextBytes);
            out.innerText = 'Decrypted content:\n\n' + text;
        }

        benchDiv.classList.remove('hidden');
        benchDiv.innerHTML = `
            <div class="benchmark">
                <div class="benchmark-title">CLIENT-SIDE WASM PERFORMANCE</div>
                <div class="benchmark-row">
                    <span class="benchmark-label">Decryption Time</span>
                    <span class="benchmark-value">${(end - start).toFixed(2)} ms</span>
                </div>
            </div>
        `;
    } catch (e) {
        out.innerText = 'Error: ' + e.message;
        console.error(e);
    }
}
