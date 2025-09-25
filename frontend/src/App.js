import React, { useState, useCallback } from 'react';
import { Upload, Download, Key, FileText, Zap, CheckCircle, XCircle, AlertCircle } from 'lucide-react';
import { Button } from './components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from './components/ui/card';
import { Input } from './components/ui/input';
import { Label } from './components/ui/label';
import { Tabs, TabsContent, TabsList, TabsTrigger } from './components/ui/tabs';
import { Badge } from './components/ui/badge';
import { Alert, AlertDescription } from './components/ui/alert';
import { Textarea } from './components/ui/textarea';
import './App.css';

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL;

function App() {
  const [files, setFiles] = useState([]);
  const [cfxKey, setCfxKey] = useState('');
  const [isProcessing, setIsProcessing] = useState(false);
  const [results, setResults] = useState(null);
  const [dragActive, setDragActive] = useState(false);

  const handleDrag = useCallback((e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  }, []);

  const handleDrop = useCallback((e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);

    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const droppedFiles = Array.from(e.dataTransfer.files);
      setFiles(prev => [...prev, ...droppedFiles]);
    }
  }, []);

  const handleFileSelect = (e) => {
    if (e.target.files) {
      const selectedFiles = Array.from(e.target.files);
      setFiles(prev => [...prev, ...selectedFiles]);
    }
  };

  const removeFile = (index) => {
    setFiles(prev => prev.filter((_, i) => i !== index));
  };

  const handleDecrypt = async () => {
    if (files.length === 0) return;

    setIsProcessing(true);
    setResults(null);

    try {
      const formData = new FormData();
      files.forEach(file => {
        formData.append('files', file);
      });
      formData.append('cfx_key', cfxKey);

      const response = await fetch(`${BACKEND_URL}/api/decrypt`, {
        method: 'POST',
        body: formData,
      });

      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }

      const result = await response.json();
      setResults(result);
    } catch (error) {
      console.error('Decryption failed:', error);
      setResults({
        results: [],
        total_files: files.length,
        successful_decryptions: 0,
        error: error.message
      });
    } finally {
      setIsProcessing(false);
    }
  };

  const downloadFile = (content, filename) => {
    const blob = new Blob([content], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename.replace('.fxap', '.lua');
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900">
      {/* Background Effects */}
      <div className="absolute inset-0 opacity-20">
        <div className="w-full h-full" style={{
          backgroundImage: "url(\"data:image/svg+xml,%3Csvg width='60' height='60' viewBox='0 0 60 60' xmlns='http://www.w3.org/2000/svg'%3E%3Cg fill='none' fillRule='evenodd'%3E%3Cg fill='%239C92AC' fillOpacity='0.03'%3E%3Ccircle cx='30' cy='30' r='1'/%3E%3C/g%3E%3C/g%3E%3C/svg%3E\")"
        }}></div>
      </div>
      
      <div className="relative z-10 container mx-auto px-4 py-8 max-w-6xl">
        {/* Header */}
        <div className="text-center mb-12">
          <div className="inline-flex items-center gap-3 mb-4">
            <div className="p-3 bg-gradient-to-r from-blue-500 to-cyan-500 rounded-2xl shadow-lg">
              <Zap className="h-8 w-8 text-white" />
            </div>
            <h1 className="text-5xl font-bold bg-gradient-to-r from-white to-blue-200 bg-clip-text text-transparent">
              FiveM Script Recovery
            </h1>
          </div>
          <p className="text-xl text-slate-300 max-w-2xl mx-auto leading-relaxed">
            Recover your lost FiveM Lua scripts from FXAP files. Upload your encrypted scripts and CFX license key to get back your source code.
          </p>
        </div>

        <Tabs defaultValue="decrypt" className="w-full">
          <TabsList className="grid w-full grid-cols-2 mb-8">
            <TabsTrigger value="decrypt" className="text-base">Script Recovery</TabsTrigger>
            <TabsTrigger value="guide" className="text-base">Usage Guide</TabsTrigger>
          </TabsList>

          <TabsContent value="decrypt" className="space-y-8">
            {/* CFX License Key Input */}
            <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-sm">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-white">
                  <Key className="h-5 w-5 text-blue-400" />
                  CFX License Key
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  <Label htmlFor="cfx-key" className="text-slate-300">
                    Enter your CFX license key (optional but recommended)
                  </Label>
                  <Input
                    id="cfx-key"
                    type="text"
                    placeholder="cfx_..."
                    value={cfxKey}
                    onChange={(e) => setCfxKey(e.target.value)}
                    className="bg-slate-700/50 border-slate-600 text-white placeholder-slate-400"
                    data-testid="cfx-key-input"
                  />
                  <p className="text-sm text-slate-400">
                    Your CFX license key helps decrypt files more accurately. You can find this in your CFX Keymaster dashboard.
                  </p>
                </div>
              </CardContent>
            </Card>

            {/* File Upload Area */}
            <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-sm">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-white">
                  <Upload className="h-5 w-5 text-green-400" />
                  Upload FXAP Files
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div
                  className={`border-2 border-dashed rounded-xl p-8 text-center transition-all duration-200 ${
                    dragActive 
                      ? 'border-blue-400 bg-blue-400/10' 
                      : 'border-slate-600 hover:border-slate-500'
                  }`}
                  onDragEnter={handleDrag}
                  onDragLeave={handleDrag}
                  onDragOver={handleDrag}
                  onDrop={handleDrop}
                  data-testid="file-drop-zone"
                >
                  <Upload className="mx-auto h-12 w-12 text-slate-400 mb-4" />
                  <p className="text-lg text-slate-300 mb-2">
                    Drag & drop your FXAP files here
                  </p>
                  <p className="text-slate-400 mb-4">
                    or click to browse files
                  </p>
                  <Input
                    type="file"
                    multiple
                    accept=".fxap,.lua"
                    onChange={handleFileSelect}
                    className="hidden"
                    id="file-upload"
                    data-testid="file-input"
                  />
                  <Label htmlFor="file-upload">
                    <Button variant="secondary" className="cursor-pointer" data-testid="browse-files-btn">
                      Browse Files
                    </Button>
                  </Label>
                </div>

                {/* File List */}
                {files.length > 0 && (
                  <div className="mt-6 space-y-2">
                    <h3 className="text-white font-semibold">Selected Files:</h3>
                    {files.map((file, index) => (
                      <div key={index} className="flex items-center justify-between bg-slate-700/30 p-3 rounded-lg">
                        <div className="flex items-center gap-2">
                          <FileText className="h-4 w-4 text-blue-400" />
                          <span className="text-slate-300">{file.name}</span>
                          <Badge variant="secondary">{(file.size / 1024).toFixed(1)} KB</Badge>
                        </div>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => removeFile(index)}
                          className="text-red-400 hover:text-red-300"
                          data-testid={`remove-file-${index}`}
                        >
                          Remove
                        </Button>
                      </div>
                    ))}
                  </div>
                )}

                {/* Decrypt Button */}
                {files.length > 0 && (
                  <div className="mt-6">
                    <Button
                      onClick={handleDecrypt}
                      disabled={isProcessing}
                      className="w-full bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-700 hover:to-cyan-700 text-white font-semibold py-3 text-lg"
                      data-testid="decrypt-btn"
                    >
                      {isProcessing ? (
                        <>
                          <div className="animate-spin h-5 w-5 mr-2 border-2 border-white border-t-transparent rounded-full"></div>
                          Decrypting...
                        </>
                      ) : (
                        <>
                          <Zap className="h-5 w-5 mr-2" />
                          Decrypt Files
                        </>
                      )}
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Results */}
            {results && (
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-sm">
                <CardHeader>
                  <CardTitle className="flex items-center justify-between text-white">
                    <span>Decryption Results</span>
                    <Badge variant={results.successful_decryptions > 0 ? "default" : "destructive"}>
                      {results.successful_decryptions}/{results.total_files} Success
                    </Badge>
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  {results.error && (
                    <Alert className="border-red-500/50 bg-red-500/10">
                      <AlertCircle className="h-4 w-4" />
                      <AlertDescription className="text-red-300">
                        {results.error}
                      </AlertDescription>
                    </Alert>
                  )}

                  {results.results.map((result, index) => (
                    <div key={index} className="space-y-3">
                      <div className="flex items-center justify-between bg-slate-700/30 p-4 rounded-lg">
                        <div className="flex items-center gap-3">
                          {result.success ? (
                            <CheckCircle className="h-5 w-5 text-green-400" />
                          ) : (
                            <XCircle className="h-5 w-5 text-red-400" />
                          )}
                          <div>
                            <p className="text-white font-medium">{result.filename}</p>
                            {result.method_used && (
                              <p className="text-sm text-slate-400">Method: {result.method_used}</p>
                            )}
                            {result.error && (
                              <p className="text-sm text-red-400">{result.error}</p>
                            )}
                          </div>
                        </div>
                        {result.success && result.content && (
                          <Button
                            onClick={() => downloadFile(result.content, result.filename)}
                            size="sm"
                            className="bg-green-600 hover:bg-green-700"
                            data-testid={`download-${index}`}
                          >
                            <Download className="h-4 w-4 mr-2" />
                            Download
                          </Button>
                        )}
                      </div>

                      {/* Code Preview */}
                      {result.success && result.content && (
                        <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-600">
                          <div className="flex items-center justify-between mb-2">
                            <Label className="text-slate-300 font-medium">Recovered Code Preview:</Label>
                            <Badge variant="outline">{result.content.split('\n').length} lines</Badge>
                          </div>
                          <Textarea
                            value={result.content.substring(0, 1000) + (result.content.length > 1000 ? '\n... (truncated)' : '')}
                            readOnly
                            className="bg-slate-800/50 border-slate-600 text-green-400 font-mono text-sm min-h-[200px]"
                            data-testid={`code-preview-${index}`}
                          />
                        </div>
                      )}
                    </div>
                  ))}
                </CardContent>
              </Card>
            )}
          </TabsContent>

          <TabsContent value="guide" className="space-y-6">
            <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-sm">
              <CardHeader>
                <CardTitle className="text-white">How to Use the FiveM Script Recovery Tool</CardTitle>
              </CardHeader>
              <CardContent className="space-y-6 text-slate-300">
                <div className="space-y-4">
                  <h3 className="text-lg font-semibold text-white">Step 1: Get Your CFX License Key</h3>
                  <p>
                    Visit the <a href="https://keymaster.fivem.net" target="_blank" rel="noopener noreferrer" className="text-blue-400 hover:text-blue-300">CFX Keymaster</a> dashboard 
                    and find your license key. It should start with "cfx_". This key is essential for decrypting FXAP files.
                  </p>
                </div>

                <div className="space-y-4">
                  <h3 className="text-lg font-semibold text-white">Step 2: Upload Your Files</h3>
                  <p>
                    Upload your FXAP files (.fxap or .lua files that are actually in FXAP format). You can drag and drop multiple files 
                    or use the browse button to select them.
                  </p>
                </div>

                <div className="space-y-4">
                  <h3 className="text-lg font-semibold text-white">Step 3: Decrypt and Download</h3>
                  <p>
                    Click the "Decrypt Files" button. The tool will try multiple decryption methods to recover your Lua scripts. 
                    Successfully decrypted files can be downloaded as .lua files.
                  </p>
                </div>

                <Alert className="border-blue-500/50 bg-blue-500/10">
                  <AlertCircle className="h-4 w-4" />
                  <AlertDescription className="text-blue-300">
                    <strong>Note:</strong> This tool is designed to help you recover your own lost scripts. 
                    Make sure you have the legal right to decrypt the files you're uploading.
                  </AlertDescription>
                </Alert>

                <div className="space-y-4">
                  <h3 className="text-lg font-semibold text-white">Supported Formats</h3>
                  <ul className="list-disc list-inside space-y-2 text-slate-400">
                    <li>FXAP files from FiveM Escrow system</li>
                    <li>Lua files encrypted with FXAP format</li>
                    <li>Files protected with CFX license keys</li>
                    <li>Various obfuscation methods (XOR, Caesar cipher, etc.)</li>
                  </ul>
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

export default App;