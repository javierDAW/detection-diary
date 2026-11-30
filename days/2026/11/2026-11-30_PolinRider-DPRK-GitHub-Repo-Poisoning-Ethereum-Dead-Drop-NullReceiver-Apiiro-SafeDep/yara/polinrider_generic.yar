/*
  Title: PolinRider - Ethereum dead-drop loader and padded build-config injection - generic rules
  Author: Jarmi
  Date: 2026-11-30
  Reference: The Hacker News 2026-11-26 (Ravie Lakshmanan) and Aviatrix 2026-11-26, citing Apiiro and SafeDep
  Scope: Rule 1 matches source files (JavaScript or Python loader, e.g. the 58-line SafeDep conftest.py / utils loader) that
  carry the published dead-drop wallets, the "helloipbot!!" destination-wallet marker or the /0x/cls and /0x/ls stage paths.
  Rule 2 matches build config or test config files where code is hidden after hundreds of spaces on one line (Apiiro),
  which pushes it off-screen in editors and diff views.
  Not published: file hashes, exact loader file names beyond conftest.py, payload contents. No hash matching here.
*/

rule PolinRider_EtherHiding_Loader_Generic
{
    meta:
        author = "Jarmi"
        description = "Repository-embedded loader that resolves its C2 from an Ethereum dead drop (published PolinRider wallets or the helloipbot!! marker) and fetches the /0x/cls or /0x/ls stages"
        date = "2026-11-30"
        reference = "https://thehackernews.com/2026/11/north-korea-linked-polinrider-poisons.html"
        confidence = "medium"
        family = "PolinRider"
    strings:
        $w1 = "a322E5f3D311D3080e6f0121063e9aDC2490Ef1a" ascii wide nocase
        $w2 = "3b1574417524c11a7403c4b232CAcBb320CceBC6" ascii wide nocase
        $w3 = "1eEf0849EDa15d87f64e51C73C8442Cf3c8bCEF3" ascii wide nocase
        $tx1 = "5b0086e52e12bc127cc02eb629701e04b393bd4db08d0139b1f94f78339cdaec" ascii nocase
        $tx2 = "bc84b5bfd7d1fc64f0d7a3d3a0e76e8b989ea44b8a09f8382afee192e1f3317d" ascii nocase
        $mk_hex = "68656c6c6f6970626f742121" ascii nocase
        $mk_txt = "helloipbot!!" ascii
        $p_cls = "/0x/cls" ascii
        $p_ls = "/0x/ls" ascii
        $node_i = /node["'`,\s]+-i\b/ ascii
    condition:
        filesize < 2MB and
        (
            ($w1 or $w2 or $w3 or $tx1 or $tx2 or $mk_hex or $mk_txt) or
            (($p_cls or $p_ls) and $node_i)
        )
}

rule PolinRider_Padded_Build_Config_Injection_Generic
{
    meta:
        author = "Jarmi"
        description = "Build or test config file with executable code hidden after 200+ spaces on a single line, the PolinRider repository-poisoning hiding technique reported by Apiiro"
        date = "2026-11-30"
        reference = "https://apiiro.com/blog/polinrider-north-korea-worm-forged-github-commits"
        confidence = "low"
        family = "PolinRider"
    strings:
        $pad_js = /[ ]{200,}[^ \r\n]{0,40}(eval\(|require\(|Function\(|child_process|spawn\(|exec\()/ ascii
        $pad_py = /[ ]{200,}[^ \r\n]{0,40}(exec\(|eval\(|__import__|subprocess|base64\.b64decode)/ ascii
        $cfg1 = "module.exports" ascii
        $cfg2 = "export default" ascii
        $cfg3 = "import pytest" ascii
        $cfg4 = "def pytest_" ascii
        $cfg5 = "\"scripts\"" ascii
    condition:
        filesize < 512KB and
        ($pad_js or $pad_py) and
        ($cfg1 or $cfg2 or $cfg3 or $cfg4 or $cfg5)
}
