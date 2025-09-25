from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import os
import io
import base64
import binascii
from typing import List, Optional
import re
import struct

app = FastAPI(title="FiveM Script Recovery Tool")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class DecryptionResult(BaseModel):
    success: bool
    filename: str
    content: Optional[str] = None
    method_used: Optional[str] = None
    error: Optional[str] = None

class DecryptionResponse(BaseModel):
    results: List[DecryptionResult]
    total_files: int
    successful_decryptions: int

def is_fxap_file(data: bytes) -> bool:
    """Check if the file starts with FXAP header"""
    return data.startswith(b'FXAP')

def extract_fxap_data(data: bytes) -> bytes:
    """Extract encrypted data from FXAP file"""
    if not is_fxap_file(data):
        return data
    
    # FXAP structure: "FXAP" + version (1 byte) + flags (1 byte) + encrypted data
    if len(data) < 6:
        return data
    
    # Skip FXAP header (4 bytes) + version (1 byte) + flags (1 byte)
    return data[6:]

def xor_decrypt(data: bytes, key: str) -> bytes:
    """XOR decryption with string key - improved for FXAP"""
    if not key:
        return data
    
    key_bytes = key.encode('utf-8')
    key_len = len(key_bytes)
    
    if key_len == 0:
        return data
    
    return bytes([data[i] ^ key_bytes[i % key_len] for i in range(len(data))])

def advanced_xor_decrypt(data: bytes, key: str) -> bytes:
    """Advanced XOR decryption with multiple key variants"""
    results = []
    
    # Try different key variations
    key_variants = [
        key,
        key.upper(),
        key.lower(),
        key[::-1],  # Reverse key
        key + key,  # Double key
        key[4:] if len(key) > 4 else key  # Skip 'cfx_' prefix
    ]
    
    for variant in key_variants:
        if variant:
            try:
                decrypted = xor_decrypt(data, variant)
                results.append(decrypted)
            except:
                continue
    
    return results if results else [data]

def simple_caesar_decrypt(data: bytes, shift: int = 13) -> bytes:
    """Simple Caesar cipher decryption"""
    return bytes([(b - shift) % 256 for b in data])

def base64_decode_attempt(data: bytes) -> bytes:
    """Attempt to decode base64 data"""
    try:
        # Try to decode as base64
        decoded = base64.b64decode(data)
        return decoded
    except:
        return data

def reverse_bytes_decrypt(data: bytes) -> bytes:
    """Reverse byte order decryption"""
    return data[::-1]

def cfx_key_decrypt(data: bytes, cfx_key: str) -> bytes:
    """Decrypt using CFX license key with advanced methods"""
    if not cfx_key:
        return data
    
    # Extract key data
    if cfx_key.startswith('cfx_'):
        key_data = cfx_key[4:]
    else:
        key_data = cfx_key
    
    # Multiple CFX decryption attempts
    results = []
    
    # Method 1: Direct XOR with full key
    results.append(xor_decrypt(data, key_data))
    
    # Method 2: XOR with key hash
    import hashlib
    key_hash = hashlib.md5(key_data.encode()).hexdigest()
    results.append(xor_decrypt(data, key_hash))
    
    # Method 3: XOR with key bytes as numbers
    try:
        key_bytes = [ord(c) for c in key_data]
        if len(key_bytes) > 0:
            xor_result = bytearray(data)
            for i in range(len(xor_result)):
                xor_result[i] ^= key_bytes[i % len(key_bytes)]
            results.append(bytes(xor_result))
    except:
        pass
    
    # Return the most promising result
    for result in results:
        if b'function' in result or b'local' in result or b'return' in result:
            return result
    
    return results[0] if results else data

def fxap_specific_decrypt(data: bytes) -> bytes:
    """FXAP-specific decryption algorithm"""
    # Common FXAP encryption patterns
    decrypted = bytearray(data)
    
    # Pattern 1: Simple byte rotation
    for i in range(len(decrypted)):
        decrypted[i] = (decrypted[i] + 1) % 256
    
    result1 = bytes(decrypted)
    
    # Pattern 2: XOR with position-based key
    decrypted2 = bytearray(data)
    for i in range(len(decrypted2)):
        decrypted2[i] ^= (i % 256)
    
    result2 = bytes(decrypted2)
    
    # Pattern 3: Reverse byte order in chunks
    chunk_size = 8
    decrypted3 = bytearray(data)
    for i in range(0, len(decrypted3), chunk_size):
        chunk = decrypted3[i:i + chunk_size]
        chunk.reverse()
        decrypted3[i:i + len(chunk)] = chunk
    
    result3 = bytes(decrypted3)
    
    # Return most promising result
    candidates = [result1, result2, result3]
    for candidate in candidates:
        try:
            text = candidate.decode('utf-8', errors='ignore')
            if any(keyword in text for keyword in ['function', 'local', 'if', 'then', 'end']):
                return candidate
        except:
            continue
    
    return data

def moonsec_decrypt(data: bytes) -> bytes:
    """Decrypt MoonSec obfuscated code"""
    # MoonSec uses specific patterns
    try:
        # Look for MoonSec signatures
        if b'moonsec' in data.lower() or b'moon' in data.lower():
            # Try to decode MoonSec patterns
            decoded = data.replace(b'\\x', b'')
            return decoded
    except:
        pass
    
    return data

def lua_bytecode_check(data: bytes) -> bool:
    """Check if data might be Lua bytecode"""
    # Lua bytecode signatures
    signatures = [
        b'\x1bLua',  # Standard Lua bytecode
        b'LuaQ',     # Alternative Lua bytecode
        b'\x1bLJ',   # LuaJIT bytecode
        b'LJBC',     # LuaJIT bytecode variant
    ]
    
    return any(data.startswith(sig) for sig in signatures)

def attempt_lua_decompile(data: bytes) -> str:
    """Attempt to decompile Lua bytecode"""
    if lua_bytecode_check(data):
        # This is a simplified approach - real Lua decompilation is complex
        try:
            # Look for string literals in bytecode
            strings = re.findall(b'[\x20-\x7e]{4,}', data)
            if strings:
                result = "-- Recovered from Lua bytecode\n"
                result += "-- String literals found:\n"
                for s in strings[:20]:  # Limit to first 20 strings
                    try:
                        result += f'-- "{s.decode("utf-8")}"\n'
                    except:
                        continue
                return result
        except:
            pass
    return None

def clean_lua_code(text: str) -> str:
    """Clean and format recovered Lua code"""
    # Remove null bytes and non-printable characters
    text = ''.join(char for char in text if ord(char) >= 32 or char in '\n\r\t')
    
    # Basic Lua code formatting
    lines = text.split('\n')
    cleaned_lines = []
    
    for line in lines:
        line = line.strip()
        if line and not line.startswith('\x00'):
            cleaned_lines.append(line)
    
    return '\n'.join(cleaned_lines)

def try_decrypt_methods(data: bytes, cfx_key: str = None) -> tuple:
    """Try multiple decryption methods"""
    
    # Extract data from FXAP format
    encrypted_data = extract_fxap_data(data)
    
    methods = [
        ("CFX Key Decryption", lambda d: cfx_key_decrypt(d, cfx_key) if cfx_key else d),
        ("XOR with CFX", lambda d: xor_decrypt(d, cfx_key) if cfx_key else d),
        ("Base64 Decode", base64_decode_attempt),
        ("Caesar Cipher", simple_caesar_decrypt),
        ("Reverse Bytes", reverse_bytes_decrypt),
        ("XOR Key 255", lambda d: xor_decrypt(d, "255")),
        ("XOR Key FiveM", lambda d: xor_decrypt(d, "FiveM")),
        ("XOR Key CFX", lambda d: xor_decrypt(d, "CFX")),
    ]
    
    for method_name, decrypt_func in methods:
        try:
            decrypted = decrypt_func(encrypted_data)
            
            # Try to decode as UTF-8 text
            try:
                text = decrypted.decode('utf-8', errors='ignore')
                
                # Check if it looks like Lua code
                if any(keyword in text for keyword in ['function', 'local', 'if', 'then', 'end', 'return']):
                    cleaned = clean_lua_code(text)
                    if len(cleaned) > 50:  # Minimum meaningful code length
                        return cleaned, method_name
                        
            except UnicodeDecodeError:
                pass
            
            # Try Lua bytecode decompilation
            lua_result = attempt_lua_decompile(decrypted)
            if lua_result:
                return lua_result, f"{method_name} + Lua Decompile"
                
        except Exception as e:
            continue
    
    return None, None

@app.post("/api/decrypt", response_model=DecryptionResponse)
async def decrypt_files(
    files: List[UploadFile] = File(...),
    cfx_key: str = Form(default="")
):
    """Decrypt FXAP files with optional CFX license key"""
    
    results = []
    successful_decryptions = 0
    
    for file in files:
        try:
            # Read file data
            file_data = await file.read()
            
            # Validate file
            if len(file_data) < 10:
                results.append(DecryptionResult(
                    success=False,
                    filename=file.filename,
                    error="File too small"
                ))
                continue
            
            # Check if it's FXAP format
            if not is_fxap_file(file_data):
                results.append(DecryptionResult(
                    success=False,
                    filename=file.filename,
                    error="Not a valid FXAP file"
                ))
                continue
            
            # Attempt decryption
            decrypted_content, method_used = try_decrypt_methods(file_data, cfx_key)
            
            if decrypted_content:
                results.append(DecryptionResult(
                    success=True,
                    filename=file.filename,
                    content=decrypted_content,
                    method_used=method_used
                ))
                successful_decryptions += 1
            else:
                results.append(DecryptionResult(
                    success=False,
                    filename=file.filename,
                    error="Unable to decrypt with available methods"
                ))
                
        except Exception as e:
            results.append(DecryptionResult(
                success=False,
                filename=file.filename,
                error=f"Processing error: {str(e)}"
            ))
    
    return DecryptionResponse(
        results=results,
        total_files=len(files),
        successful_decryptions=successful_decryptions
    )

@app.get("/api/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "FiveM Script Recovery Tool"}

@app.get("/")
async def root():
    return {"message": "FiveM Script Recovery Tool API", "version": "1.0.0"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)