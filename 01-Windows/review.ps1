# Local review only. Run with permission to read Security logs.
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4688; StartTime=(Get-Date).AddHours(-24)} |
ForEach-Object {
    $fields = @{}
    foreach ($item in ([xml]$_.ToXml()).Event.EventData.Data) {
        $fields[$item.Name] = $item.InnerText
    }
    [pscustomobject]@{
        Time=$_.TimeCreated; Event=$_.Id; Hostname=$_.MachineName
        Actor=$fields.SubjectUserName; Target=$fields.TargetUserName
        Source=$fields.IpAddress; Process=$fields.NewProcessName
    }
}
