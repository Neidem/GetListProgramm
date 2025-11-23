using Microsoft.Win32;
using System.Diagnostics;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

class Program
{
    static void Main()
    {
        Console.WriteLine("Сбор информации...");

        var systemInfo = GetSystemInfo();
        File.WriteAllText("system_report.txt", systemInfo, Encoding.UTF8);

        var programs = GetInstalledPrograms();
        File.WriteAllLines("programs.csv", programs, Encoding.UTF8);

        Console.WriteLine("Готово!");
        Console.WriteLine("Файлы созданы: system_report.txt, programs.csv");
    }

    // -------------------- SYSTEM INFO --------------------

    static string GetSystemInfo()
    {
        StringBuilder sb = new();

        sb.AppendLine("=== SYSTEM INFORMATION ===");
        sb.AppendLine($"Computer Name: {Environment.MachineName}");
        sb.AppendLine($"User Name: {Environment.UserName}");
        sb.AppendLine($"OS: {RuntimeInformation.OSDescription}");
        sb.AppendLine($"64-bit OS: {Environment.Is64BitOperatingSystem}");
        sb.AppendLine($"CPU Cores: {Environment.ProcessorCount}");
        sb.AppendLine($"Local IP: {GetLocalIP()}");
        sb.AppendLine($"Public IP: {GetPublicIP()}");
        sb.AppendLine($"RAM (GB): {GetRAM()}");
        sb.AppendLine($"System Boot Time: {GetBootTime()}");
        sb.AppendLine();

        sb.AppendLine("=== DRIVES ===");
        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.IsReady)
            {
                sb.AppendLine($"{drive.Name} - {drive.TotalSize / 1024 / 1024 / 1024} GB total, " +
                              $"{drive.AvailableFreeSpace / 1024 / 1024 / 1024} GB free");
            }
        }

        return sb.ToString();
    }

    static string GetLocalIP()
    {
        string ip = Dns.GetHostAddresses(Dns.GetHostName())
                       .FirstOrDefault(x =>
                           x.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?
                       .ToString();

        return ip ?? "Unknown";
    }

    static string GetPublicIP()
    {
        try
        {
            using var wc = new WebClient();
            return wc.DownloadString("https://api.ipify.org");
        }
        catch
        {
            return "Unknown";
        }
    }

    static string GetBootTime()
    {
        try
        {
            var searcher = new ManagementObjectSearcher("SELECT LastBootUpTime FROM Win32_OperatingSystem");
            var result = searcher.Get().Cast<ManagementObject>().First();
            var raw = result["LastBootUpTime"].ToString();
            return ManagementDateTimeConverter.ToDateTime(raw).ToString();
        }
        catch
        {
            return "Unknown";
        }
    }

    static string GetRAM()
    {
        try
        {
            var searcher = new ManagementObjectSearcher("SELECT TotalPhysicalMemory FROM Win32_ComputerSystem");
            var result = searcher.Get().Cast<ManagementObject>().First();
            double bytes = Convert.ToDouble(result["TotalPhysicalMemory"]);
            return (bytes / 1024 / 1024 / 1024).ToString("0.00");
        }
        catch
        {
            return "Unknown";
        }
    }

    // -------------------- PROGRAMS --------------------

    static List<string> GetInstalledPrograms()
    {
        List<string> programs = new();
        HashSet<string> added = new(); // чтобы не было дублей

        string[] registryPaths =
        {
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    };

        foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
        {
            foreach (string path in registryPaths)
            {
                using var key = root.OpenSubKey(path);
                if (key == null) continue;

                foreach (string sub in key.GetSubKeyNames())
                {
                    using var subKey = key.OpenSubKey(sub);
                    if (subKey == null) continue;

                    string name = subKey.GetValue("DisplayName") as string;
                    if (string.IsNullOrWhiteSpace(name))
                        continue;

                    // ---------------------------------------------------------
                    // УБИРАЕМ ВСЁ ЛИШНЕЕ
                    // ---------------------------------------------------------

                    // 1. Системные компоненты
                    if (subKey.GetValue("SystemComponent")?.ToString() == "1")
                        continue;

                    // 2. MSI-внутренние подпакеты
                    if (subKey.GetValue("ParentKeyName") != null)
                        continue;

                    // 3. ReleaseType = Update / Hotfix
                    string releaseType = subKey.GetValue("ReleaseType") as string;
                    if (releaseType == "Update" || releaseType == "Security Update" || releaseType == "Hotfix")
                        continue;

                    // 4. KB-апдейты Windows
                    if (name.StartsWith("KB") ||
                        name.StartsWith("Update for") ||
                        name.StartsWith("Security Update for"))
                        continue;

                    // 5. Технические компоненты Office (оставляем только основную строку)
                    string lower = name.ToLower();

                    string[] officeGarbage =
                    {
                    "click-to-run",
                    "proofing",
                    "mui",
                    "telemetry",
                    "vc runtime",
                    "vc++",
                    "vcredist",
                    "edge webview2",
                    "hub",
                    "helper",
                    "component",
                    "sdk",
                    "add-in",
                    "addin",
                    "update",
                    "hotfix",
                    "runtime",
                    "language pack"
                };

                    if (officeGarbage.Any(x => lower.Contains(x)))
                        continue;

                    // 6. Игнорируем десятки подпакетов Office 16
                    if (lower.StartsWith("microsoft office") &&
                        !lower.Contains("professional") &&
                        !lower.Contains("enterprise") &&
                        !lower.Contains("standard") &&
                        !lower.Contains("home") &&
                        !lower.Contains("365") &&
                        !lower.Contains("proplus"))
                    {
                        continue;
                    }

                    // ---------------------------------------------------------

                    // Защита от дублей
                    if (!added.Add(name))
                        continue;

                    // Чистим имя
                    name = name.Replace("\"", "'").Trim();

                    programs.Add($"\"{name}\"");
                }
            }
        }

        return programs;
    }
}