dodgeCase({f:'sigma/01_',h:'Could you talk to the controller without being seen?',
p:'This time the attacker is inside, on an office laptop with a Python tool. The plant has an alarm for that.',
say:'a program that is not one of the engineers\u2019 talks to a controller, on port 44818 or 2222.',
base:{Initiated:'true',DestinationPort:44818,SourceIp:'198.51.100.20',Image:'C:\\Python\\python.exe'},
cards:[{n:'Change the language',d:'The same tool, written for Node.',c:'C:\\Tools\\node.exe',e:{Image:'C:\\Tools\\node.exe'},no:'It does not matter which one it is. It is not an engineers\u2019 program.'},
{n:'Use the other port',d:'2222 instead of 44818.',c:'python.exe, port 2222',e:{DestinationPort:2222},no:'The rule looks at both doors.'},
{n:'Change its name',d:'Call it RSLinx.exe, like the program of the engineers.',c:'C:\\Users\\Public\\RSLinx.exe',e:{Image:'C:\\Users\\Public\\RSLinx.exe'}}],
won:'The alarm had a list of guests, and it only asked for the name. Anybody can say that he is on the list. An exception is a door, and it has to be looked after like the others.',
now:'We found this hole while making this challenge. The rule now looks at the folder as well, where only an administrator can write.',still:'Our rule does not see it.'});
