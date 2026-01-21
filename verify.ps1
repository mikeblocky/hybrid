# Verification Script
$ErrorActionPreference = "Stop"

echo "Building project..."
cargo build --jobs 1
if ($LASTEXITCODE -ne 0) { exit 1 }

$serverPath = "target/debug/hybrid-server.exe"
$clientPath = "target/debug/hybrid-client.exe"

echo "Starting Server..."
$serverProcess = Start-Process -FilePath $serverPath -PassThru -NoNewWindow
Start-Sleep -Seconds 2

try {
    echo "Creating test file..."
    "This is a secret message sent via post-quantum cryptography." | Out-File -Encoding utf8 test.txt

    echo "Generating keys..."
    New-Item -ItemType Directory -Force keys
    & $clientPath keygen --output keys --name alice
    & $clientPath keygen --output keys --name bob

    echo "Alice uploading file for Bob..."
    # Alice encrypts for Bob using Bob's KEM PK and signs with Alice's SIG SK
    $uploadOutput = & $clientPath upload --file test.txt --recipient-pk keys/bob_kem.pub --sender-sk keys/alice_sig.key --url http://localhost:3000
    echo $uploadOutput
    
    # Extract ID. Assuming output format "Upload successful! File ID: <uuid>"
    if ($uploadOutput -match "File ID: ([a-f0-9-]+)") {
        $fileId = $matches[1]
        echo "File ID: $fileId"
    } else {
        throw "Failed to extract File ID"
    }

    echo "Bob downloading file..."
    # Bob decrypts using Bob's KEM SK and verifies Alice's SIG PK
    & $clientPath download --id $fileId --output downloaded.txt --receiver-sk keys/bob_kem.key --sender-pk keys/alice_sig.pub --url http://localhost:3000

    echo "Verifying content..."
    $original = Get-Content test.txt -Raw
    $downloaded = Get-Content downloaded.txt -Raw
    
    if ($original.Trim() -eq $downloaded.Trim()) {
        echo "SUCCESS: Decrypted content matches original."
    } else {
        echo "FAILURE: Content mismatch."
        echo "Original: $original"
        echo "Downloaded: $downloaded"
        exit 1
    }

} finally {
    echo "Stopping Server..."
    Stop-Process -Id $serverProcess.Id -Force
}
