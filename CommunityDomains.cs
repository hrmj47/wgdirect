using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace WGDirect
{
    public sealed class CommunityDomains
    {
        private static readonly Regex Domain = new Regex(
            @"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z",
            RegexOptions.CultureInvariant);
        private readonly HashSet<string> suffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> exact = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public CommunityDomains(string[] files)
        {
            foreach (string path in files)
                foreach (string line in File.ReadLines(path))
                    if (line.StartsWith("full:", StringComparison.Ordinal)) exact.Add(line.Substring(5));
                    else suffixes.Add(line);
        }

        public bool Matches(string name)
        {
            if (String.IsNullOrEmpty(name)) return false;
            if (exact.Contains(name) || suffixes.Contains(name)) return true;
            for (int dot = name.IndexOf('.'); dot >= 0; dot = name.IndexOf('.', dot + 1))
                if (suffixes.Contains(name.Substring(dot + 1))) return true;
            return false;
        }

        public static string NormalizeRule(string value, bool allowIranTld)
        {
            bool full = value.StartsWith("full:", StringComparison.Ordinal);
            if (full) value = value.Substring(5);
            else if (value.StartsWith("domain:", StringComparison.Ordinal)) value = value.Substring(7);
            else if (value.StartsWith("+.", StringComparison.Ordinal)) value = value.Substring(2);
            try { value = new IdnMapping().GetAscii(value.TrimEnd('.')).ToLowerInvariant(); }
            catch (ArgumentException) { return null; }
            bool iranTld = allowIranTld && !full && (value == "ir" || value == "xn--mgba3a4f16a");
            IPAddress address;
            if (value.Length > 253 || !Domain.IsMatch(value) || (!iranTld && value.IndexOf('.') < 0) ||
                IPAddress.TryParse(value, out address)) return null;
            return full ? "full:" + value : value;
        }

        public static string Download(string url, int maximum)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.AllowAutoRedirect = false;
            request.Timeout = 15000;
            request.ReadWriteTimeout = 10000;
            request.UserAgent = "WGDirect";
            // Explicit TLS 1.2 also supports Windows PowerShell 5.1 installations with older defaults.
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            using (var response = (HttpWebResponse)request.GetResponse())
            using (var stream = response.GetResponseStream())
            using (var data = new MemoryStream())
            {
                if (response.StatusCode != HttpStatusCode.OK || response.ContentLength > maximum)
                    throw new IOException("Unexpected community feed response.");
                byte[] buffer = new byte[16384];
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (data.Length + read > maximum) throw new IOException("Community feed exceeds its size limit.");
                    data.Write(buffer, 0, read);
                }
                return new UTF8Encoding(false, true).GetString(data.ToArray()).TrimStart('\uFEFF');
            }
        }
    }
}
