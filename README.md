# Google Authenticator Secret Key Extraction Guide

## Overview
This guide explains how to extract the Base32 secret key from Google Authenticator's export feature. This secret key can be used with command-line tools like `oathtool` to generate OTP codes programmatically.

---

## Prerequisites

- Google Authenticator app installed on your mobile device
- Oracle Linux 8 server (or any Linux system)
- Python 3 installed
- Your VPN/service account already added to Google Authenticator

---

## Part 1: Export QR Code from Google Authenticator

### Step 1: Open Google Authenticator App

1. Open the **Google Authenticator** app on your phone
2. Tap the **Menu** (☰) in the top-left/right corner
3. Select **"Transfer codes"** 

### Step 2: Export Your Account

1. Select **"Export codes"**
2. **Select codes:** Choose the account(s) you want to export
3. Tap **"Next"**
4. You may need to authenticate (PIN, fingerprint, etc.)

### Step 3: Save/Screenshot the QR Code

A QR code will be displayed on your screen. You need to capture this:

**Option A: Screenshot**
- Take a screenshot of the QR code
- Use any QR code reader apps on your phone


**Option B: Photo**
- Scan or Take a photo of the screen with another device
- Save or store the code somewhere safe (we will need this in during running the script)

This will output something like:
```
QR-Code:otpauth-migration://offline?data=CjQKC...AA
```

Copy the entire `otpauth-migration://offline?data=...` URI.

---

## Part 2: Extract Secret Key on Linux Server

### Step 1: Install Python 3 (if not already installed)

```bash
# Check if Python 3 is installed
python3 --version

# If not installed, install it
sudo dnf install python3 -y
```

### Step 2: Create the Extraction Script

```bash
nano ~/extract_gauth_secret.py
```

**Paste this complete script:**

```python
#!/usr/bin/env python3
import base64 as b64
import sys
from urllib.parse import parse_qs, urlparse

def extract_secret_from_migration(uri):
    """
    Extract Base32 secret key from Google Authenticator migration URI
    """
    try:
        # Parse the URI
        parsed = urlparse(uri)
        params = parse_qs(parsed.query)
        
        if 'data' not in params:
            print("Error: No 'data' parameter found in URI")
            return None
            
        data = params['data'][0]
        
        # Fix base64 padding if needed
        missing_padding = len(data) % 4
        if missing_padding:
            data += '=' * (4 - missing_padding)
        
        # Decode base64
        decoded = b64.b64decode(data)
        
        print("\n" + "="*60)
        print("EXTRACTING SECRET KEY FROM GOOGLE AUTHENTICATOR")
        print("="*60 + "\n")
        
        # Parse the protobuf structure manually
        i = 0
        secret_bytes = None
        account_name = None
        issuer = None
        
        while i < len(decoded):
            if i >= len(decoded):
                break
                
            # Read field tag
            tag = decoded[i]
            field_num = tag >> 3
            wire_type = tag & 0x07
            i += 1
            
            # Length-delimited field (wire type 2)
            if wire_type == 2:
                length = decoded[i]
                i += 1
                field_data = decoded[i:i+length]
                
                # Field 1 contains the OTP parameters
                if field_num == 1:
                    j = 0
                    while j < len(field_data):
                        nested_tag = field_data[j]
                        nested_field = nested_tag >> 3
                        nested_wire = nested_tag & 0x07
                        j += 1
                        
                        if nested_wire == 2:
                            nested_len = field_data[j]
                            j += 1
                            nested_data = field_data[j:j+nested_len]
                            
                            # Field 1 = secret (raw bytes)
                            if nested_field == 1:
                                secret_bytes = nested_data
                            
                            # Field 2 = account name
                            elif nested_field == 2:
                                account_name = nested_data.decode('utf-8', errors='ignore')
                            
                            # Field 3 = issuer
                            elif nested_field == 3:
                                issuer = nested_data.decode('utf-8', errors='ignore')
                            
                            j += nested_len
                        else:
                            j += 1
                
                i += length
            else:
                i += 1
        
        # Convert secret to Base32
        if secret_bytes:
            secret_base32 = b64.b32encode(secret_bytes).decode('ascii')
            
            print("✓ Account:", account_name if account_name else "N/A")
            print("✓ Issuer:", issuer if issuer else "N/A")
            print("\n" + "="*60)
            print("YOUR BASE32 SECRET KEY:")
            print("="*60)
            print(f"\n{secret_base32}\n")
            print("="*60)
            print("\n⚠️  IMPORTANT: Keep this secret key secure!")
            print("   Anyone with this key can generate your OTP codes.\n")
            
            return secret_base32
        else:
            print("❌ Could not extract secret from the data.")
            return None
            
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return None

def main():
    print("\n" + "="*60)
    print("GOOGLE AUTHENTICATOR SECRET KEY EXTRACTOR")
    print("="*60)
    print("\nThis script extracts the Base32 secret key from")
    print("Google Authenticator's export QR code.\n")
    
    # Get URI from user
    print("Please paste your complete otpauth-migration:// URI below:")
    print("(It should start with: otpauth-migration://offline?data=...)")
    print("-"*60)
    
    migration_uri = input().strip()
    
    # Validate URI format
    if not migration_uri.startswith("otpauth-migration://"):
        print("\n❌ Error: URI must start with 'otpauth-migration://'")
        print("   Please export the QR code again and scan it properly.")
        sys.exit(1)
    
    # Extract the secret
    secret = extract_secret_from_migration(migration_uri)
    
    if secret:
        print("✓ Extraction successful!")
        print("\nYou can now use this secret with tools like 'oathtool':")
        print(f"  oathtool --totp --base32 {secret}")
    else:
        print("\n❌ Extraction failed. Please try again.")
        sys.exit(1)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Operation cancelled by user.")
        sys.exit(0)
```

### Step 3: Make Script Executable

```bash
chmod +x ~/extract_gauth_secret.py
```

---


### Step 4: Run the Extraction Script

```bash
python3 ~/extract_gauth_secret.py
```

When prompted, **paste the complete migration URI** (the full string starting with `otpauth-migration://offline?data=...`)

**Example:**
```
otpauth-migration://offline?data=CjQKCkg1MjM0NTY3ODkwEg1kYmFAb2N2LmdvdiGJkGhvYxMjM0NTY3ODkwAA
```

### Step 5: Save Your Secret Key

The script will output:
```
============================================================
YOUR BASE32 SECRET KEY:
============================================================

JBSWY3DPEHPK3PXP

============================================================
```

**Copy this secret key and store it securely!**

---

## Part 3: Verify the Secret Key

Test that your secret key works:

```bash
# Install oathtool
sudo dnf install oathtool -y

# Generate OTP code
oathtool --totp --base32 YOUR_SECRET_KEY_HERE
```

**Compare the output with your Google Authenticator app** - they should show the same 6-digit code.

---

## Security Considerations

### ⚠️ IMPORTANT WARNINGS

1. **Keep the secret key secure** - Anyone with this key can generate your OTP codes
2. **Never share** your secret key or migration URI
3. **Delete screenshots** of QR codes after extraction
4. **Secure your extraction script** if it contains the secret:
   ```bash
   chmod 700 ~/extract_gauth_secret.py
   ```
5. **Use secure transfer methods** when moving files to your server

### Best Practices

- Only extract secrets when absolutely necessary
- Use encrypted connections (SSH/SCP) for file transfers
- Delete temporary files after extraction:
  ```bash
  rm -f /path/to/qr-code-screenshot.png
  ```
- Consider using a password manager to store the secret securely

---

## Troubleshooting

### "Error: Incorrect padding"
- Ensure you copied the complete URI
- Check for missing characters at the beginning or end
- Make sure the URI starts with `otpauth-migration://`

### "No clear base32 pattern found"
- The QR code format might be different
- Try re-exporting from Google Authenticator
- Ensure the screenshot/image is clear and readable

### Generated OTP doesn't match
- Check your server's time synchronization:
  ```bash
  sudo timedatectl set-ntp true
  date
  ```
- OTP codes are time-based and require accurate system time

### "Could not extract secret from the data"
- The protobuf structure might be different
- Try updating the script or contact support
- Verify the QR code scanned correctly

---

## Cleanup

After successful extraction, remove the script and temporary files:

```bash
# Remove the extraction script
rm -f ~/extract_gauth_secret.py

# Remove QR code images
rm -f /path/to/qr-code-screenshot.png

# Remove zbar if no longer needed
sudo dnf remove -y zbar
```

---

## What's Next?

Now that you have your Base32 secret key, you can:
1. Use it with `oathtool` to generate OTP codes automatically
2. Set up automated VPN connections
3. Integrate with scripts and automation tools

**Ready to proceed with OpenVPN setup?**
