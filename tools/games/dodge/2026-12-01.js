dodgeCase({f:'sigma/01_',h:'Could you delete the backups in silence?',
p:'Now you have the notebook, and you are on step 4. The backups are in E:\\Backups. This time there is an alarm.',
say:'an order to delete appears together with the ending of a Veeam file: .vbk, .vib or .vbm.',
base:{Image:'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'},
cards:[{n:'Use the old command line',d:'cmd instead of PowerShell.',c:'cmd.exe /c del E:\\Backups\\*.vbk',e:{Image:'C:\\Windows\\System32\\cmd.exe',CommandLine:'cmd.exe /c del E:\\Backups\\*.vbk'},no:'The rule also looks at that one. It is not about the program.'},
{n:'Begin with the small files',d:'Only the daily changes.',c:'Remove-Item E:\\Backups\\*.vib',e:{CommandLine:'powershell.exe Remove-Item E:\\Backups\\*.vib'},no:'That ending is on the list as well.'},
{n:'Delete the folder',d:'The complete folder, without naming what is inside.',c:'Remove-Item E:\\Backups -Recurse',e:{CommandLine:'powershell.exe Remove-Item E:\\Backups -Recurse'}}],
won:'You have deleted everything, and you have not written the ending of any file. The rule was looking for words, and not for the damage. There is always another way of saying the same thing.',
now:'We found this hole while making this challenge. The rule now also sees when a backup folder is deleted. Even so, what does not fail is a copy that nobody can delete.',still:'Our rule does not see it.'});
