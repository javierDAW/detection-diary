dodgeCase({f:'sigma/05_',h:'Could you hide your page better?',
p:'Now the page is yours. It answers \u201cnot found\u201d, and inside it brings you what you have asked for. There is an alarm for that.',
say:'a page in the VPN folders says 404, \u201cnot found\u201d, and weighs more than 5,000 bytes. A real one weighs very little.',
base:{'cs-uri-stem':'/vpn/media/logo.sig','sc-status':404,'sc-bytes':9000},
cards:[{n:'Give it another ending',d:'.deb instead of .sig.',c:'/vpn/media/logo.deb, 404, 9,000 bytes',e:{'cs-uri-stem':'/vpn/media/logo.deb'},no:'That ending is on the list as well.'},
{n:'Put it in another folder',d:'With the scripts of the VPN.',c:'/vpn/scripts/logo.sig, 404, 9,000 bytes',e:{'cs-uri-stem':'/vpn/scripts/logo.sig'},no:'The rule also looks there.'},
{n:'Say it in small pieces',d:'Each answer weighs 1,200 bytes.',c:'/vpn/media/logo.sig, 404, 1,200 bytes',e:{'sc-bytes':1200}}],
won:'The rule knew how much your lie weighed, so you have made it lighter. A rule that looks for one exact trace lasts until somebody reads it.',
now:'',still:'We have not changed this rule, because it would ring with normal pages. Another rule of the case covers the hole: it looks at the file on the day that it is written, and there it does not matter how much each answer weighs.'});
