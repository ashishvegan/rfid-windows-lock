# Auto-elevate to Administrator if needed
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`"" -Verb RunAs
    exit
}

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

function Get-CliPath {
    $installed = "$env:ProgramFiles\RfidWindowsLock\rfid-lock-cli.exe"
    if (Test-Path $installed) { return $installed }
    $local = Join-Path $PSScriptRoot "..\windows\build\Release\rfid-lock-cli.exe"
    if (Test-Path $local) { return (Resolve-Path $local).Path }
    return $null
}

function Invoke-CliWithServicePause {
    param(
        [string]$CliPath,
        [string[]]$Arguments,
        [string]$StdInText = $null
    )
    $svc = Get-Service -Name "RfidLockService" -ErrorAction SilentlyContinue
    $wasRunning = ($svc -and $svc.Status -eq "Running")
    if ($wasRunning) {
        Stop-Service -Name "RfidLockService" -Force
        $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    }

    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $CliPath
        $psi.Arguments = ($Arguments -join " ")
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.RedirectStandardInput = ($null -ne $StdInText)

        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($null -ne $StdInText) {
            $proc.StandardInput.Write($StdInText)
            $proc.StandardInput.Close()
        }
        $stdout = $proc.StandardOutput.ReadToEnd()
        $stderr = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()

        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            Output   = ($stdout + "`n" + $stderr).Trim()
        }
    }
    finally {
        if ($wasRunning) {
            Start-Service -Name "RfidLockService" -ErrorAction SilentlyContinue
        }
    }
}

[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="RFID Windows Lock Manager"
        Width="560" Height="640"
        WindowStartupLocation="CenterScreen"
        ResizeMode="CanMinimize"
        Background="#F4F6F9"
        FontFamily="Segoe UI">
    <Window.Resources>
        <Style TargetType="Button">
            <Setter Property="Padding" Value="12,7"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Background" Value="#2563EB"/>
            <Setter Property="Foreground" Value="White"/>
        </Style>
        <Style TargetType="TextBox">
            <Setter Property="Padding" Value="8,6"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="BorderBrush" Value="#CBD5E1"/>
            <Setter Property="BorderThickness" Value="1"/>
        </Style>
        <Style TargetType="PasswordBox">
            <Setter Property="Padding" Value="8,6"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="BorderBrush" Value="#CBD5E1"/>
            <Setter Property="BorderThickness" Value="1"/>
        </Style>
    </Window.Resources>

    <Grid Margin="18">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- Header & Service Status -->
        <Border Grid.Row="0" Background="White" CornerRadius="8" Padding="14" Margin="0,0,0,12" BorderBrush="#E2E8F0" BorderThickness="1">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <StackPanel>
                    <TextBlock Text="RFID Windows Lock Manager" FontSize="17" FontWeight="Bold" Foreground="#0F172A"/>
                    <TextBlock x:Name="TxtServiceStatus" Text="Service: Checking..." FontSize="13" Foreground="#475569" Margin="0,4,0,0"/>
                </StackPanel>
                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                    <Button x:Name="BtnStartSvc" Content="Start" Background="#16A34A" Margin="0,0,6,0"/>
                    <Button x:Name="BtnStopSvc" Content="Stop" Background="#DC2626"/>
                </StackPanel>
            </Grid>
        </Border>

        <!-- Windows Account Setup -->
        <Border Grid.Row="1" Background="White" CornerRadius="8" Padding="14" Margin="0,0,0,12" BorderBrush="#E2E8F0" BorderThickness="1">
            <StackPanel>
                <TextBlock Text="Windows Account &amp; ESP32 Pairing" FontSize="14" FontWeight="Bold" Foreground="#0F172A" Margin="0,0,0,10"/>
                <Grid>
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="130"/>
                        <ColumnDefinition Width="*"/>
                    </Grid.ColumnDefinitions>
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>

                    <TextBlock Grid.Row="0" Grid.Column="0" Text="Domain:" VerticalAlignment="Center" Foreground="#334155" Margin="0,0,0,8"/>
                    <TextBox x:Name="TxtDomain" Grid.Row="0" Grid.Column="1" Margin="0,0,0,8"/>

                    <TextBlock Grid.Row="1" Grid.Column="0" Text="Username / Email:" VerticalAlignment="Center" Foreground="#334155" Margin="0,0,0,8"/>
                    <TextBox x:Name="TxtUser" Grid.Row="1" Grid.Column="1" Margin="0,0,0,8"/>

                    <TextBlock Grid.Row="2" Grid.Column="0" Text="Windows Password:" VerticalAlignment="Center" Foreground="#334155"/>
                    <PasswordBox x:Name="TxtPass" Grid.Row="2" Grid.Column="1"/>
                </Grid>
                <Button x:Name="BtnSaveCreds" Content="Save Credentials &amp; Pair ESP32" Margin="0,12,0,0" HorizontalAlignment="Right"/>
            </StackPanel>
        </Border>

        <!-- Enrolled RFID Cards -->
        <Border Grid.Row="2" Background="White" CornerRadius="8" Padding="14" Margin="0,0,0,12" BorderBrush="#E2E8F0" BorderThickness="1">
            <Grid>
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                    <RowDefinition Height="Auto"/>
                </Grid.RowDefinitions>
                <TextBlock Grid.Row="0" Text="Enrolled RFID Cards" FontSize="14" FontWeight="Bold" Foreground="#0F172A" Margin="0,0,0,8"/>
                <ListBox x:Name="LstCards" Grid.Row="1" FontFamily="Consolas" FontSize="12" BorderBrush="#CBD5E1" BorderThickness="1"/>
                <StackPanel Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
                    <Button x:Name="BtnRefreshCards" Content="Refresh" Background="#64748B" Margin="0,0,8,0"/>
                    <Button x:Name="BtnRemoveCard" Content="Remove Selected" Background="#DC2626" Margin="0,0,8,0"/>
                    <Button x:Name="BtnAddCard" Content="+ Add New Card (Tap 15s)" Background="#0EA5E9"/>
                </StackPanel>
            </Grid>
        </Border>

        <!-- Status Log -->
        <Border Grid.Row="3" Background="#0F172A" CornerRadius="6" Padding="10">
            <TextBlock x:Name="TxtLog" Text="Ready." Foreground="#E2E8F0" FontFamily="Consolas" FontSize="12" TextWrapping="Wrap"/>
        </Border>
    </Grid>
</Window>
"@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [Windows.Markup.XamlReader]::Load($reader)

$txtServiceStatus = $window.FindName("TxtServiceStatus")
$btnStartSvc      = $window.FindName("BtnStartSvc")
$btnStopSvc       = $window.FindName("BtnStopSvc")
$txtDomain        = $window.FindName("TxtDomain")
$txtUser          = $window.FindName("TxtUser")
$txtPass          = $window.FindName("TxtPass")
$btnSaveCreds     = $window.FindName("BtnSaveCreds")
$lstCards         = $window.FindName("LstCards")
$btnRefreshCards  = $window.FindName("BtnRefreshCards")
$btnRemoveCard    = $window.FindName("BtnRemoveCard")
$btnAddCard       = $window.FindName("BtnAddCard")
$txtLog           = $window.FindName("TxtLog")

# Pre-fill sensible defaults (MicrosoftAccount vs Local)
$localUser = Get-LocalUser -Name $env:USERNAME -ErrorAction SilentlyContinue
if ($localUser -and $localUser.PrincipalSource -eq "MicrosoftAccount") {
    $txtDomain.Text = "MicrosoftAccount"
    $txtUser.Text = ""
} else {
    $txtDomain.Text = $env:COMPUTERNAME
    $txtUser.Text = $env:USERNAME
}

function Update-ServiceStatus {
    $svc = Get-Service -Name "RfidLockService" -ErrorAction SilentlyContinue
    if (-not $svc) {
        $txtServiceStatus.Text = "Service: Not Installed (run install.ps1 first)"
        $btnStartSvc.IsEnabled = $false
        $btnStopSvc.IsEnabled = $false
    } elseif ($svc.Status -eq "Running") {
        $txtServiceStatus.Text = "Service: Running"
        $btnStartSvc.IsEnabled = $false
        $btnStopSvc.IsEnabled = $true
    } else {
        $txtServiceStatus.Text = "Service: $($svc.Status)"
        $btnStartSvc.IsEnabled = $true
        $btnStopSvc.IsEnabled = $false
    }
}

function Refresh-Cards {
    $cli = Get-CliPath
    if (-not $cli) {
        $txtLog.Text = "rfid-lock-cli.exe not found."
        return
    }
    $res = Invoke-CliWithServicePause -CliPath $cli -Arguments @("list-cards")
    $lstCards.Items.Clear()
    $cardsLine = ($res.Output -split "`r?`n" | Where-Object { $_ -match "^CARDS\s+" } | Select-Object -First 1)
    if ($cardsLine) {
        $parts = $cardsLine -split "\s+"
        if ($parts.Length -gt 2) {
            for ($i = 2; $i -lt $parts.Length; $i++) {
                [void]$lstCards.Items.Add($parts[$i])
            }
        }
        $txtLog.Text = "Loaded $($lstCards.Items.Count) enrolled card(s)."
    } else {
        $txtLog.Text = "Could not query ESP32 cards: $($res.Output)"
    }
    Update-ServiceStatus
}

$btnStartSvc.Add_Click({
    Start-Service -Name "RfidLockService" -ErrorAction SilentlyContinue
    Update-ServiceStatus
    $txtLog.Text = "Service started."
})

$btnStopSvc.Add_Click({
    Stop-Service -Name "RfidLockService" -Force -ErrorAction SilentlyContinue
    Update-ServiceStatus
    $txtLog.Text = "Service stopped."
})

$btnSaveCreds.Add_Click({
    $cli = Get-CliPath
    if (-not $cli) { $txtLog.Text = "rfid-lock-cli.exe not found."; return }
    if ([string]::IsNullOrWhiteSpace($txtUser.Text) -or [string]::IsNullOrEmpty($txtPass.Password)) {
        [System.Windows.MessageBox]::Show("Please enter both Username/Email and Password.", "Missing Fields", "OK", "Warning") | Out-Null
        return
    }

    $txtLog.Text = "Saving DPAPI credentials and pairing ESP32..."
    $stdin = "$($txtDomain.Text.Trim())`n$($txtUser.Text.Trim())`n$($txtPass.Password)`n"
    $res = Invoke-CliWithServicePause -CliPath $cli -Arguments @("setup", "--non-interactive") -StdInText $stdin
    $txtPass.Clear()
    Update-ServiceStatus
    $txtLog.Text = $res.Output
    if ($res.ExitCode -eq 0) {
        [System.Windows.MessageBox]::Show("Credentials saved and ESP32 paired successfully!", "Success", "OK", "Information") | Out-Null
    } else {
        [System.Windows.MessageBox]::Show($res.Output, "Setup Error", "OK", "Error") | Out-Null
    }
})

$btnRefreshCards.Add_Click({ Refresh-Cards })

$btnAddCard.Add_Click({
    $cli = Get-CliPath
    if (-not $cli) { $txtLog.Text = "rfid-lock-cli.exe not found."; return }

    $btnAddCard.IsEnabled = $false
    $txtLog.Text = "Tap your new RFID card on the RC522 reader within 15 seconds..."
    [System.Windows.Threading.Dispatcher]::CurrentDispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)

    $res = Invoke-CliWithServicePause -CliPath $cli -Arguments @("enroll-card")
    $btnAddCard.IsEnabled = $true
    $txtLog.Text = $res.Output
    if ($res.ExitCode -eq 0) {
        Refresh-Cards
        [System.Windows.MessageBox]::Show("New RFID card enrolled!", "Card Enrolled", "OK", "Information") | Out-Null
    } else {
        Update-ServiceStatus
        [System.Windows.MessageBox]::Show($res.Output, "Enroll Failed", "OK", "Warning") | Out-Null
    }
})

$btnRemoveCard.Add_Click({
    $selected = $lstCards.SelectedItem
    if (-not $selected) {
        [System.Windows.MessageBox]::Show("Select a card hash from the list first.", "No Selection", "OK", "Information") | Out-Null
        return
    }
    $cli = Get-CliPath
    $res = Invoke-CliWithServicePause -CliPath $cli -Arguments @("remove-card", "$selected")
    $txtLog.Text = $res.Output
    Refresh-Cards
})

$window.Add_Loaded({
    Update-ServiceStatus
    Refresh-Cards
})

[void]$window.ShowDialog()
