/*
  Title: Cairn AI-agent campaign against MONAI Label - Python startup-file payload shapes (sitecustomize.py / usercustomize.py / .pth)
  Author: Jarmi
  Date: 2026-11-22
  Reference: https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/
  Scope: Amazon Threat Intelligence reports that AI agents wrote a Python reverse-shell payload to sitecustomize.py through a MONAI Label path traversal
  (GHSA-qc22-rmgc-vg94). The payload content and hashes were NOT published. These rules describe generic shapes (reverse shell, encoded loader);
  no sample was analysed and the rules were not run against real files. Scan only Python startup files (sitecustomize.py, usercustomize.py, *.pth)
  to keep false positives manageable; the same strings appear in legitimate networking code elsewhere.
*/

rule Python_Startup_File_Reverse_Shell_Shape
{
    meta:
        author = "Jarmi"
        description = "Small Python text file combining socket connect with descriptor duplication, pty spawn or subprocess and a Unix shell path - reverse-shell shape expected in a planted sitecustomize.py"
        date = "2026-11-22"
        reference = "https://thehackernews.com/2026/11/attackers-ai-agents-found-zero-day-in.html"
        confidence = "low"
        family = "generic Python reverse shell (Cairn / MONAI Label sitecustomize.py)"
    strings:
        $sock = "socket" ascii
        $conn = ".connect(" ascii
        $dup = "os.dup2" ascii
        $pty = "pty.spawn" ascii
        $sub = "subprocess" ascii
        $sh = "/bin/sh" ascii
        $bash = "/bin/bash" ascii
    condition:
        filesize < 20KB and $sock and $conn and ($dup or $pty or $sub) and ($sh or $bash)
}

rule Python_Startup_File_Encoded_Loader_Shape
{
    meta:
        author = "Jarmi"
        description = "Small Python text file that executes decoded content (exec or compile with base64, marshal or zlib) - encoded-loader shape for a planted Python startup file"
        date = "2026-11-22"
        reference = "https://github.com/Project-MONAI/MONAILabel/security/advisories/GHSA-qc22-rmgc-vg94"
        confidence = "low"
        family = "generic Python encoded loader (startup-file persistence)"
    strings:
        $exec = "exec(" ascii
        $compile = "compile(" ascii
        $b64 = "b64decode" ascii
        $base64 = "base64" ascii
        $marshal = "marshal.loads" ascii
        $zlib = "zlib.decompress" ascii
    condition:
        filesize < 50KB and ($exec or $compile) and ($b64 or $base64 or $marshal or $zlib)
}
