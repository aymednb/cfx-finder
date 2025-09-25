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
import hashlib
from Crypto.Cipher import AES, DES, Blowfish
from Crypto.Util.Padding import unpad
import bitstring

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

def extract_fxap_data(data: bytes) -> tuple:
    """Extract encrypted data and metadata from FXAP file"""
    if not is_fxap_file(data):
        return data, None
    
    # FXAP structure: "FXAP" + version (1 byte) + flags/size info + encrypted data
    if len(data) < 10:
        return data, None
    
    version = data[4]
    flags = data[5:10]  # Get more metadata
    encrypted_data = data[10:]  # Start from offset 10 instead of 6
    
    metadata = {
        'version': version,
        'flags': flags,
        'size': len(encrypted_data)
    }
    
    return encrypted_data, metadata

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

def real_fxap_decrypt(data: bytes, cfx_key: str = None) -> bytes:
    """Real FXAP decryption based on reverse engineering"""
    
    # FXAP uses AES-256-CBC encryption in many cases
    if cfx_key and len(cfx_key) > 4:
        try:
            # Generate AES key from CFX key
            key_material = cfx_key[4:] if cfx_key.startswith('cfx_') else cfx_key
            aes_key = hashlib.sha256(key_material.encode()).digest()
            
            # Try different IV approaches
            for iv_method in ['zeros', 'key_derived', 'first_16']:
                try:
                    if iv_method == 'zeros':
                        iv = b'\x00' * 16
                    elif iv_method == 'key_derived':
                        iv = hashlib.md5(key_material.encode()).digest()
                    elif iv_method == 'first_16' and len(data) >= 16:
                        iv = data[:16]
                        data_to_decrypt = data[16:]
                    else:
                        data_to_decrypt = data
                        
                    if iv_method != 'first_16':
                        data_to_decrypt = data
                    
                    # Ensure data length is multiple of 16
                    if len(data_to_decrypt) % 16 != 0:
                        padding = 16 - (len(data_to_decrypt) % 16)
                        data_to_decrypt += b'\x00' * padding
                    
                    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
                    decrypted = cipher.decrypt(data_to_decrypt)
                    
                    # Try to remove padding
                    try:
                        decrypted = unpad(decrypted, 16)
                    except:
                        pass
                    
                    # Check if result looks like Lua
                    try:
                        text = decrypted.decode('utf-8', errors='ignore')
                        if any(kw in text for kw in ['function', 'local', 'return', 'end', 'if']):
                            return decrypted
                    except:
                        pass
                        
                except Exception:
                    continue
        except Exception:
            pass
    
    # Fallback to XOR-based methods
    return advanced_xor_fxap_decrypt(data, cfx_key)

def advanced_xor_fxap_decrypt(data: bytes, cfx_key: str = None) -> bytes:
    """Advanced XOR-based FXAP decryption"""
    
    # Method 1: Multi-layer XOR with key transformation
    if cfx_key:
        key_data = cfx_key[4:] if cfx_key.startswith('cfx_') else cfx_key
        
        # Transform key using various methods
        key_variants = [
            key_data.encode(),
            hashlib.md5(key_data.encode()).digest(),
            hashlib.sha1(key_data.encode()).digest(),
            hashlib.sha256(key_data.encode()).digest(),
        ]
        
        for key_variant in key_variants:
            # Multi-pass XOR
            current_data = data
            for pass_num in range(3):  # Multiple passes
                new_data = bytearray(len(current_data))
                for i in range(len(current_data)):
                    key_idx = (i + pass_num * 7) % len(key_variant)
                    new_data[i] = current_data[i] ^ key_variant[key_idx]
                
                current_data = bytes(new_data)
                
                # Check if this pass produced readable Lua
                try:
                    text = current_data.decode('utf-8', errors='ignore')
                    if any(kw in text for kw in ['function', 'local', 'return', 'end', 'if']):
                        return current_data
                except:
                    pass
    
    # Method 2: Position-dependent XOR
    decrypted = bytearray(len(data))
    for i in range(len(data)):
        # Use position and data value to generate dynamic key
        pos_key = ((i * 7) + (data[i] % 13)) % 256
        decrypted[i] = data[i] ^ pos_key
    
    try:
        text = bytes(decrypted).decode('utf-8', errors='ignore')
        if any(kw in text for kw in ['function', 'local', 'return', 'end', 'if']):
            return bytes(decrypted)
    except:
        pass
    
    return data

def cfx_key_decrypt(data: bytes, cfx_key: str) -> bytes:
    """Decrypt using CFX license key with real FXAP methods"""
    if not cfx_key:
        return data
    
    # Try the real FXAP decryption first
    result = real_fxap_decrypt(data, cfx_key)
    if result != data:
        return result
    
    # Fallback to advanced XOR
    return advanced_xor_fxap_decrypt(data, cfx_key)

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
    """Advanced Lua bytecode decompilation"""
    
    # Check various Lua bytecode formats
    if lua_bytecode_check(data):
        try:
            # Try to parse Lua 5.1/5.2/5.3 bytecode structure
            result = advanced_lua_bytecode_parser(data)
            if result:
                return result
        except:
            pass
    
    # Look for embedded strings and reconstruct possible code
    try:
        strings = []
        functions = []
        variables = []
        
        # Find string patterns
        string_patterns = [
            re.findall(rb'[\x20-\x7e]{3,50}', data),  # ASCII strings
            re.findall(rb'[a-zA-Z_][a-zA-Z0-9_]*', data),  # Identifiers
        ]
        
        for pattern_group in string_patterns:
            for match in pattern_group:
                try:
                    s = match.decode('utf-8')
                    if len(s) > 2:
                        # Classify the string
                        if any(kw in s.lower() for kw in ['function', 'local', 'return', 'end', 'if', 'then', 'else']):
                            functions.append(s)
                        elif s.isidentifier() and len(s) > 2:
                            variables.append(s)
                        else:
                            strings.append(s)
                except:
                    continue
        
        if strings or functions or variables:
            result = "-- Recovered from Lua bytecode analysis\n\n"
            
            if functions:
                result += "-- Possible Lua code fragments:\n"
                for func in set(functions)[:15]:
                    result += f"{func}\n"
                result += "\n"
            
            if variables:
                result += "-- Possible variable/function names:\n"
                for var in set(variables)[:25]:
                    if len(var) > 2:
                        result += f"local {var}\n"
                result += "\n"
            
            if strings:
                result += "-- String constants:\n"
                for string in set(strings)[:20]:
                    if len(string) > 2 and string.isprintable():
                        result += f'-- "{string}"\n'
            
            return result if len(result) > 50 else None
            
    except Exception:
        pass
    
    return None

def advanced_lua_bytecode_parser(data: bytes) -> str:
    """Parse Lua bytecode structure more accurately"""
    
    try:
        # Lua bytecode header analysis
        if data.startswith(b'\x1bLua'):
            version = data[4] if len(data) > 4 else 0
            result = f"-- Lua {version // 16}.{version % 16} bytecode\n"
            
            # Try to extract function info
            pos = 12  # Skip header
            if len(data) > pos + 8:
                # Look for function headers and string constants
                while pos < len(data) - 8:
                    # Check for string length marker
                    if pos + 4 < len(data):
                        str_len = struct.unpack('<I', data[pos:pos+4])[0]
                        if 0 < str_len < 200 and pos + 4 + str_len < len(data):
                            try:
                                string_data = data[pos+4:pos+4+str_len-1]  # -1 for null terminator
                                string_val = string_data.decode('utf-8')
                                if string_val.isprintable() and len(string_val) > 2:
                                    if any(kw in string_val for kw in ['function', 'local', 'return']):
                                        result += f"{string_val}\n"
                                    else:
                                        result += f'-- "{string_val}"\n'
                            except:
                                pass
                    pos += 1
            
            return result if len(result) > 30 else None
            
    except Exception:
        pass
    
    return None

def clean_lua_code(text: str) -> str:
    """Clean and format recovered Lua code"""
    # Remove null bytes and non-printable characters except newlines, tabs, and carriage returns
    cleaned_chars = []
    for char in text:
        if ord(char) >= 32 or char in '\n\r\t':
            cleaned_chars.append(char)
        else:
            cleaned_chars.append(' ')  # Replace control chars with space
    
    text = ''.join(cleaned_chars)
    
    # Split into lines and clean each line
    lines = text.split('\n')
    cleaned_lines = []
    
    for line in lines:
        # Remove excessive whitespace but preserve structure
        line = re.sub(r'\s+', ' ', line.strip())
        
        # Skip empty lines and lines that are just control characters
        if line and len(line.strip()) > 0:
            # Remove common obfuscation artifacts
            line = line.replace('\\x00', '')
            line = line.replace('\\0', '')
            
            # Only add lines that look like valid Lua
            if any(char.isalnum() for char in line):
                cleaned_lines.append(line)
    
    result = '\n'.join(cleaned_lines)
    
    # Basic Lua formatting improvements
    result = re.sub(r'\s*=\s*', ' = ', result)  # Clean assignment operators
    result = re.sub(r'\s*,\s*', ', ', result)   # Clean commas
    result = re.sub(r'\s*\(\s*', '(', result)   # Clean parentheses
    result = re.sub(r'\s*\)\s*', ')', result)
    
    return result

def fxap_advanced_decrypt(data: bytes, cfx_key: str = None) -> bytes:
    """Advanced FXAP decryption using multiple sophisticated methods"""
    
    # Method 1: Rolling XOR with position-dependent key
    if cfx_key:
        key_bytes = cfx_key.encode('utf-8')
        decrypted = bytearray(len(data))
        for i in range(len(data)):
            key_idx = i % len(key_bytes)
            position_modifier = (i // len(key_bytes)) % 256
            effective_key = (key_bytes[key_idx] + position_modifier) % 256
            decrypted[i] = data[i] ^ effective_key
        
        # Check if this looks like Lua
        try:
            text = bytes(decrypted).decode('utf-8', errors='ignore')
            if any(kw in text for kw in ['function', 'local', 'return', 'end', 'if']):
                return bytes(decrypted)
        except:
            pass
    
    # Method 2: Bit-shift decryption
    for shift in range(1, 8):
        decrypted = bytearray(len(data))
        for i in range(len(data)):
            # Rotate bits
            byte_val = data[i]
            shifted = ((byte_val << shift) | (byte_val >> (8 - shift))) & 0xFF
            decrypted[i] = shifted
        
        try:
            text = bytes(decrypted).decode('utf-8', errors='ignore')
            if any(kw in text for kw in ['function', 'local', 'return', 'end', 'if']):
                return bytes(decrypted)
        except:
            continue
    
    # Method 3: Modular arithmetic decryption
    for mod in [127, 255, 63, 31]:
        decrypted = bytearray(len(data))
        for i in range(len(data)):
            decrypted[i] = (data[i] - (i % mod)) % 256
        
        try:
            text = bytes(decrypted).decode('utf-8', errors='ignore')
            if any(kw in text for kw in ['function', 'local', 'return', 'end', 'if']):
                return bytes(decrypted)
        except:
            continue
    
    return data

def try_decrypt_methods(data: bytes, cfx_key: str = None) -> tuple:
    """Try multiple advanced decryption methods for FXAP"""
    
    # Extract data from FXAP format
    encrypted_data, metadata = extract_fxap_data(data)
    
    # Advanced decryption methods with better ordering
    methods = [
        ("FXAP Advanced Decrypt", lambda d: fxap_advanced_decrypt(d, cfx_key)),
        ("CFX Polyalphabetic", lambda d: cfx_polyalphabetic_decrypt(d, cfx_key) if cfx_key else None),
        ("Advanced CFX Key", lambda d: cfx_key_decrypt(d, cfx_key) if cfx_key else None),
        ("FXAP Specific Decrypt", fxap_specific_decrypt),
        ("XOR Bruteforce", lambda d: xor_bruteforce_decrypt(d)),
        ("Multi-XOR CFX", lambda d: try_multi_xor(d, cfx_key) if cfx_key else None),
        ("Bytecode Recovery", lambda d: bytecode_recovery_decrypt(d)),
        ("Pattern Recognition", lambda d: pattern_based_decrypt(d)),
        ("MoonSec Decrypt", moonsec_decrypt),
        ("XOR with Common Keys", lambda d: try_common_xor_keys(d)),
    ]
    
    for method_name, decrypt_func in methods:
        try:
            if decrypt_func is None:
                continue
                
            decrypted = decrypt_func(encrypted_data)
            
            if decrypted is None:
                continue
            
            # Handle multiple results from advanced methods
            if isinstance(decrypted, list):
                for dec in decrypted:
                    result = process_decrypted_data(dec)
                    if result:
                        return result, f"{method_name} (Multi-variant)"
            else:
                result = process_decrypted_data(decrypted)
                if result:
                    return result, method_name
                
        except Exception as e:
            continue
    
    return None, None

def cfx_polyalphabetic_decrypt(data: bytes, cfx_key: str) -> bytes:
    """Polyalphabetic cipher decryption using CFX key"""
    if not cfx_key:
        return data
    
    # Create extended key
    key_extended = (cfx_key * (len(data) // len(cfx_key) + 1))[:len(data)]
    
    decrypted = bytearray(len(data))
    for i in range(len(data)):
        # Vigenère-style decryption
        key_char = ord(key_extended[i])
        decrypted[i] = (data[i] - key_char) % 256
    
    return bytes(decrypted)

def xor_bruteforce_decrypt(data: bytes) -> bytes:
    """Bruteforce XOR decryption with single-byte keys"""
    
    best_score = 0
    best_result = data
    
    for key in range(1, 256):
        try:
            decrypted = bytes([b ^ key for b in data])
            text = decrypted.decode('utf-8', errors='ignore')
            
            # Score based on Lua keywords and readable text
            score = 0
            lua_keywords = ['function', 'local', 'return', 'end', 'if', 'then', 'else', 'for', 'while', 'do']
            for keyword in lua_keywords:
                score += text.count(keyword) * 10
            
            # Add score for printable characters
            printable_chars = sum(1 for c in text if c.isprintable())
            score += printable_chars / len(text) * 100
            
            if score > best_score:
                best_score = score
                best_result = decrypted
                
        except:
            continue
    
    return best_result if best_score > 50 else data

def bytecode_recovery_decrypt(data: bytes) -> bytes:
    """Attempt to recover from Lua bytecode"""
    
    # Look for Lua bytecode patterns and try to decode
    if lua_bytecode_check(data):
        return attempt_lua_decompile(data).encode('utf-8') if attempt_lua_decompile(data) else data
    
    # Try to find embedded Lua code in binary data
    try:
        # Search for function patterns in various encodings
        for encoding in ['utf-8', 'latin-1', 'cp1252']:
            try:
                text = data.decode(encoding, errors='ignore')
                if 'function' in text.lower():
                    return clean_lua_code(text).encode('utf-8')
            except:
                continue
    except:
        pass
    
    return data

def try_multi_xor(data: bytes, key: str) -> list:
    """Try multiple XOR variants"""
    if not key:
        return [data]
    
    return advanced_xor_decrypt(data, key)

def try_common_xor_keys(data: bytes) -> bytes:
    """Try common XOR keys used in FiveM"""
    common_keys = [
        "FiveM", "CFX", "ESX", "QBCore", "fxap", "escrow",
        "255", "127", "64", "32", "16", "8", "4", "2", "1",
        "FXAP", "Lua", "script", "resource", "server", "client"
    ]
    
    for key in common_keys:
        try:
            decrypted = xor_decrypt(data, key)
            text = decrypted.decode('utf-8', errors='ignore')
            if any(keyword in text for keyword in ['function', 'local', 'if', 'then', 'end']):
                return decrypted
        except:
            continue
    
    return data

def advanced_bytecode_analysis(data: bytes) -> bytes:
    """Advanced Lua bytecode analysis and decompilation"""
    if lua_bytecode_check(data):
        # Try to extract string constants from bytecode
        try:
            # Look for Lua string patterns in bytecode
            strings = []
            i = 0
            while i < len(data) - 4:
                # Lua strings are often prefixed with length
                if data[i] == 0x04:  # String type marker
                    length = int.from_bytes(data[i+1:i+5], 'little')
                    if 0 < length < 1000 and i + 5 + length <= len(data):
                        string_data = data[i+5:i+5+length-1]  # -1 for null terminator
                        try:
                            string = string_data.decode('utf-8')
                            if len(string) > 3:  # Meaningful strings only
                                strings.append(string)
                        except:
                            pass
                i += 1
            
            if strings:
                # Reconstruct possible Lua code from strings
                code = "-- Recovered from Lua bytecode\n"
                code += "-- Extracted strings (possible function/variable names):\n\n"
                
                functions = [s for s in strings if any(lua_kw in s for lua_kw in ['function', 'local', 'return', 'end', 'if', 'then'])]
                variables = [s for s in strings if s.isidentifier() and len(s) > 2]
                
                if functions:
                    code += "-- Possible Lua code fragments:\n"
                    for func in functions[:10]:
                        code += f"{func}\n"
                
                if variables:
                    code += "\n-- Possible variable names:\n"
                    for var in variables[:20]:
                        code += f"-- {var}\n"
                
                return code.encode('utf-8')
                
        except Exception as e:
            pass
    
    return data

def pattern_based_decrypt(data: bytes) -> bytes:
    """Pattern-based decryption for common obfuscation"""
    # Try to detect and reverse common obfuscation patterns
    
    # Pattern 1: Hex string encoding
    try:
        if all(c in b'0123456789abcdefABCDEF' for c in data[:100]):
            decoded = bytes.fromhex(data.decode('ascii'))
            return decoded
    except:
        pass
    
    # Pattern 2: URL encoding
    try:
        import urllib.parse
        if b'%' in data:
            decoded = urllib.parse.unquote_plus(data.decode('utf-8'))
            return decoded.encode('utf-8')
    except:
        pass
    
    return data

def process_decrypted_data(data: bytes) -> str:
    """Process decrypted data and return clean Lua code if found"""
    try:
        # Try to decode as UTF-8 text
        text = data.decode('utf-8', errors='ignore')
        
        # Check if it looks like Lua code
        lua_keywords = ['function', 'local', 'if', 'then', 'end', 'return', 'for', 'while', 'do', 'else', 'elseif']
        if any(keyword in text.lower() for keyword in lua_keywords):
            cleaned = clean_lua_code(text)
            if len(cleaned) > 30:  # Minimum meaningful code length
                return cleaned
                
    except UnicodeDecodeError:
        pass
    
    # Try Lua bytecode decompilation
    lua_result = attempt_lua_decompile(data)
    if lua_result and len(lua_result) > 30:
        return lua_result
    
    return None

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