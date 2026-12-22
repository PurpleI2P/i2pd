/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#include <time.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <locale>
#include <sstream>
#include <thread>
#include <memory>
#include <regex>
#ifndef _WIN32
#include <sys/stat.h>
#endif

#include <utility> // for C++20 with boost < 1.81
#include <boost/asio.hpp>
#include <boost/algorithm/string.hpp>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#include "Base.h"
#include "FS.h"
#include "Log.h"
#include "Config.h"
#include "Tunnel.h"
#include "Transports.h"
#include "NetDb.hpp"
#include "HTTP.h"
#include "LeaseSet.h"
#include "Destination.h"
#include "RouterContext.h"
#include "ClientContext.h"
#include "HTTPServer.h"
#include "Daemon.h"
#include "util.h"
#include "ECIESX25519AEADRatchetSession.h"
#include "I18N.h"

#ifdef WIN32_APP
#include "Win32App.h"
#endif

// For image, style and info
#include "version.h"
#include "HTTPServerResources.h"

namespace i2p {
namespace http {

	static void LoadExtCSS (std::string fileName = "style")
	{
		auto styleFile = i2p::fs::DataDirPath ("webconsole", fileName + ".css");
		if (std::filesystem::exists(styleFile))
		{
			std::stringstream s;
			std::ifstream f(styleFile, std::ifstream::binary);
			s << f.rdbuf();
			externalCSS = s.str();
		}
		else if (!externalCSS.empty ()) // clean up external style if file was removed
			externalCSS = "";
	}

	static const std::string& GetConsoleCSS ()
	{
		return externalCSS.empty () ? internalCSS : externalCSS;
	}

	// content hash used as cache-busting asset version
	static std::string AssetVersion (std::string_view data)
	{
		uint64_t h = 1469598103934665603ULL; // FNV-1a
		for (unsigned char c: data) { h ^= c; h *= 1099511628211ULL; }
		char buf[17];
		snprintf (buf, sizeof (buf), "%016llx", (unsigned long long)h);
		return buf;
	}

	// styles and scripts are served as files (?asset=...) so the console can run under a strict CSP
	static void GetStyles (std::stringstream& s)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		s << "  <link rel=\"stylesheet\" href=\"" << webroot << "?asset=console.css&amp;v=" << AssetVersion (GetConsoleCSS ()) << "\">\r\n"
		  << "  <script src=\"" << webroot << "?asset=console.js&amp;v=" << AssetVersion (consoleJS) << "\" defer></script>\r\n";
	}

	// a page must never hang on a service that is stopped or busy: the task
	// posted there would simply never run
	const int HTTP_PAGE_WAIT_TIMEOUT = 3; // in seconds
	const char HTTP_PAGE_TUNNELS[] = "tunnels";
	const char HTTP_PAGE_TRANSIT_TUNNELS[] = "transit_tunnels";
	const char HTTP_PAGE_TRANSPORTS[] = "transports";
	const char HTTP_PAGE_LOCAL_DESTINATIONS[] = "local_destinations";
	const char HTTP_PAGE_LOCAL_DESTINATION[] = "local_destination";
	const char HTTP_PAGE_I2CP_LOCAL_DESTINATION[] = "i2cp_local_destination";
	const char HTTP_PAGE_SAM_SESSIONS[] = "sam_sessions";
	const char HTTP_PAGE_SAM_SESSION[] = "sam_session";
	const char HTTP_PAGE_I2P_TUNNELS[] = "i2p_tunnels";
	const char HTTP_PAGE_COMMANDS[] = "commands";
	const char HTTP_PAGE_LEASESETS[] = "leasesets";
	const char HTTP_PAGE_LOGS[] = "logs";
	const char HTTP_PAGE_API_STATS[] = "api_stats";
	const char HTTP_PAGE_ADDRESSBOOK[] = "addressbook";
	const char HTTP_COMMAND_ENABLE_TRANSIT[] = "enable_transit";
	const char HTTP_COMMAND_DISABLE_TRANSIT[] = "disable_transit";
	const char HTTP_COMMAND_SHUTDOWN_START[] = "shutdown_start";
	const char HTTP_COMMAND_SHUTDOWN_CANCEL[] = "shutdown_cancel";
	const char HTTP_COMMAND_SHUTDOWN_NOW[] = "terminate";
	const char HTTP_COMMAND_RUN_PEER_TEST[] = "run_peer_test";
	const char HTTP_COMMAND_RELOAD_TUNNELS_CONFIG[] = "reload_tunnels_config";
	const char HTTP_COMMAND_LOGLEVEL[] = "set_loglevel";
	const char HTTP_COMMAND_KILLSTREAM[] = "closestream";
	const char HTTP_COMMAND_LIMITTRANSIT[] = "limittransit";
	const char HTTP_COMMAND_GET_REG_STRING[] = "get_reg_string";
	const char HTTP_COMMAND_SETLANGUAGE[] = "setlanguage";
	const char HTTP_COMMAND_RELOAD_CSS[] = "reload_css";
	const char HTTP_COMMAND_EXPIRELEASE[] = "expirelease";
	const char HTTP_COMMAND_SAVE_SETTINGS[] = "save_settings";
	const char HTTP_COMMAND_RESET_SETTINGS[] = "reset_settings";
	const char HTTP_COMMAND_RESEED[] = "reseed";
	const char REG_I2P_ORIGIN[] = "http://shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p";
	const char HTTP_COMMAND_CLEAR_LOGS[] = "clear_logs";
	const char HTTP_COMMAND_ADDRESSBOOK_ADD_SUBSCRIPTION[] = "addressbook_add_subscription";
	const char HTTP_COMMAND_ADDRESSBOOK_REMOVE_SUBSCRIPTION[] = "addressbook_remove_subscription";
	const char HTTP_COMMAND_ADDRESSBOOK_FETCH_SUBSCRIPTION[] = "addressbook_fetch_subscription";
	const size_t ADDRESSBOOK_PAGE_SIZE = 100;
	const size_t ADDRESSBOOK_MAX_QUERY_LENGTH = 128;

	static constexpr size_t MAX_METRICS_SAMPLES = 360; // 60 min at 10s interval
	static std::mutex g_MetricsMutex;
	static std::deque<MetricsSample> g_MetricsHistory;
	static std::atomic<int> g_RefreshInterval { 10 }; // seconds (0 = off)

	static std::filesystem::path GetWebconsoleOverridesPath ()
	{
		return i2p::fs::DataDirPath ("webconsole.conf");
	}

	static std::string LogLevelToString (LogLevel lvl)
	{
		switch (lvl)
		{
			case eLogNone: return "none";
			case eLogCritical: return "critical";
			case eLogError: return "error";
			case eLogWarning: return "warn";
			case eLogInfo: return "info";
			case eLogDebug: return "debug";
			default: return "warn";
		}
	}

	static std::string JsonEscape (std::string_view s)
	{
		std::string out;
		out.reserve (s.size () + 8);
		for (unsigned char c : s)
		{
			switch (c)
			{
				case '"': out += "\\\""; break;
				case '\\': out += "\\\\"; break;
				case '\b': out += "\\b"; break;
				case '\f': out += "\\f"; break;
				case '\n': out += "\\n"; break;
				case '\r': out += "\\r"; break;
				case '\t': out += "\\t"; break;
				default:
					if (c < 0x20)
					{
						char buf[8];
						snprintf (buf, sizeof (buf), "\\u%04x", (unsigned int)c);
						out += buf;
					}
					else
						out += (char)c;
			}
		}
		return out;
	}

	static void ParseFormUrlEncoded (std::string_view body, std::map<std::string, std::string>& params)
	{
		size_t pos = 0;
		while (pos < body.size ())
		{
			size_t amp = body.find ('&', pos);
			std::string_view pair = (amp == std::string_view::npos) ? body.substr (pos) : body.substr (pos, amp - pos);
			if (!pair.empty ())
			{
				size_t eq = pair.find ('=');
				auto decodeField = [](std::string_view sv) {
					std::string tmp (sv);
					for (char& ch : tmp)
						if (ch == '+') ch = ' ';
					return i2p::http::UrlDecode (tmp);
				};
				if (eq != std::string_view::npos)
					params[decodeField (pair.substr (0, eq))] = decodeField (pair.substr (eq + 1));
				else
					params[decodeField (pair)] = "";
			}
			if (amp == std::string_view::npos) break;
			pos = amp + 1;
		}
	}

	void RecordMetricsSample ()
	{
		MetricsSample s;
		s.ts = i2p::util::GetSecondsSinceEpoch ();
		s.inKBps = (double)i2p::transport::transports.GetInBandwidth15s () / 1024.0;
		s.outKBps = (double)i2p::transport::transports.GetOutBandwidth15s () / 1024.0;
		s.transitKBps = (double)i2p::transport::transports.GetTransitBandwidth15s () / 1024.0;
		s.tcsr = i2p::tunnel::tunnels.GetPreciseTunnelCreationSuccessRate ();
		s.peers = (uint32_t)i2p::transport::transports.GetNumPeers ();
		s.transitTunnels = (uint32_t)i2p::tunnel::tunnels.CountTransitTunnels ();
		s.clientTunnels = (uint32_t)(i2p::tunnel::tunnels.CountInboundTunnels () + i2p::tunnel::tunnels.CountOutboundTunnels ());
		s.routers = (uint32_t)i2p::data::netdb.GetNumRouters ();

		std::lock_guard<std::mutex> lock (g_MetricsMutex);
		if (g_MetricsHistory.size () >= MAX_METRICS_SAMPLES)
			g_MetricsHistory.pop_front ();
		g_MetricsHistory.push_back (s);
	}

	std::vector<MetricsSample> GetMetricsHistory ()
	{
		std::lock_guard<std::mutex> lock (g_MetricsMutex);
		return std::vector<MetricsSample> (g_MetricsHistory.begin (), g_MetricsHistory.end ());
	}

	bool HasWebconsoleOverrides ()
	{
		std::error_code ec;
		return std::filesystem::exists (GetWebconsoleOverridesPath (), ec);
	}

	void LoadWebconsoleOverrides ()
	{
		auto path = GetWebconsoleOverridesPath ();
		std::ifstream f (path);
		if (!f.is_open ()) return;

		LogPrint (eLogInfo, "HTTPServer: Loading saved webconsole overrides from ", path.string ());
		std::string line;
		while (std::getline (f, line))
		{
			boost::algorithm::trim (line);
			if (line.empty () || line[0] == '#') continue;
			auto eq = line.find ('=');
			if (eq == std::string::npos) continue;
			std::string key = line.substr (0, eq);
			std::string val = line.substr (eq + 1);
			boost::algorithm::trim (key);
			boost::algorithm::trim (val);
			try
			{
				if (key == "bandwidth")
				{
					int bw = std::stoi (val);
					if (bw >= 12 && bw <= 1000000)
						i2p::context.SetBandwidth (bw);
				}
				else if (key == "share")
				{
					int sh = std::stoi (val);
					if (sh >= 0 && sh <= 100)
						i2p::context.SetShareRatio (sh);
				}
				else if (key == "notransit")
				{
					i2p::context.SetAcceptsTunnels (!(val == "true" || val == "1"));
				}
				else if (key == "limits.transittunnels")
				{
					uint32_t lim = std::stoul (val);
					if (lim >= 2 && lim <= TRANSIT_TUNNELS_LIMIT)
						i2p::tunnel::tunnels.SetMaxNumTransitTunnels (lim);
				}
				else if (key == "floodfill")
				{
					i2p::context.SetFloodfill (val == "true" || val == "1");
				}
				else if (key == "loglevel")
				{
					if (val == "none" || val == "critical" || val == "error" || val == "warn" || val == "info" || val == "debug")
						i2p::log::Logger ().SetLogLevel (val);
				}
				else if (key == "http.theme")
				{
					if (val == "system" || val == "dark" || val == "light" || val == "black" || val == "white")
						i2p::config::SetOption ("http.theme", val);
				}
				else if (key == "http.lang")
				{
					if (i2p::i18n::languages.find (val) != i2p::i18n::languages.end ())
						i2p::i18n::SetLanguage (val);
				}
				else if (key == "http.showTotalTCSR")
				{
					bool show = (val == "true" || val == "1");
					i2p::config::SetOption ("http.showTotalTCSR", show);
				}
				else if (key == "http.refresh")
				{
					int r = std::stoi (val);
					if (r == 0 || r == 5 || r == 10 || r == 30)
						g_RefreshInterval.store (r);
				}
			}
			catch (const std::exception& ex)
			{
				LogPrint (eLogWarning, "HTTPServer: Ignoring invalid override ", key, "=", val, ": ", ex.what ());
			}
		}
	}

	bool SaveWebconsoleOverrides ()
	{
		auto path = GetWebconsoleOverridesPath ();
		auto tmpPath = path;
		tmpPath += ".tmp";

		std::string theme; i2p::config::GetOption ("http.theme", theme);
		bool showTotalTCSR = false; i2p::config::GetOption ("http.showTotalTCSR", showTotalTCSR);
		std::string currLang = i2p::client::context.GetLanguage ()->GetLanguage ();

		std::ofstream f (tmpPath, std::ofstream::out | std::ofstream::trunc);
		if (!f.is_open ())
		{
			LogPrint (eLogError, "HTTPServer: Failed to open ", tmpPath.string (), " for writing");
			return false;
		}
		f << "# Saved from i2pd Web Console (applied after i2pd.conf on startup)\n";
		f << "bandwidth = " << i2p::context.GetBandwidthLimit () << "\n";
		f << "share = " << i2p::context.GetShareRatio () << "\n";
		f << "notransit = " << (i2p::context.AcceptsTunnels () ? "false" : "true") << "\n";
		f << "limits.transittunnels = " << i2p::tunnel::tunnels.GetMaxNumTransitTunnels () << "\n";
		f << "floodfill = " << (i2p::context.IsFloodfill () ? "true" : "false") << "\n";
		f << "loglevel = " << LogLevelToString (i2p::log::Logger ().GetLogLevel ()) << "\n";
		f << "http.theme = " << theme << "\n";
		f << "http.lang = " << currLang << "\n";
		f << "http.showTotalTCSR = " << (showTotalTCSR ? "true" : "false") << "\n";
		f << "http.refresh = " << g_RefreshInterval.load () << "\n";
		f.close ();
		if (!f)
			return false;

#ifndef _WIN32
		chmod (tmpPath.c_str (), 0600);
#endif
		std::error_code ec;
		std::filesystem::rename (tmpPath, path, ec);
		if (ec)
		{
			LogPrint (eLogError, "HTTPServer: Failed to persist ", path.string (), ": ", ec.message ());
			return false;
		}
		LogPrint (eLogInfo, "HTTPServer: Saved webconsole overrides to ", path.string ());
		return true;
	}

	bool ResetWebconsoleOverrides ()
	{
		std::error_code ec;
		auto path = GetWebconsoleOverridesPath ();
		if (!std::filesystem::exists (path, ec)) return true;
		return std::filesystem::remove (path, ec);
	}

	struct HealthCheck
	{
		std::string label;
		std::string status; // "ok", "warn", "err", "info"
		std::string detail;
	};

	struct RouterHealth
	{
		std::string overall; // "ok", "starting", "degraded", "error"
		std::string headline;
		std::string summary;
		std::vector<HealthCheck> checks;
	};

	static RouterHealth EvaluateRouterHealth ()
	{
		RouterHealth h;
		int uptime = i2p::context.GetUptime ();
		bool booting = (uptime < 90);
		auto st4 = i2p::context.GetStatus ();
		auto err4 = i2p::context.GetError ();
		auto st6 = i2p::context.GetStatusV6 ();
		auto err6 = i2p::context.GetErrorV6 ();
		bool hasV4 = i2p::context.SupportsV4 ();
		bool hasV6 = i2p::context.SupportsV6 ();

		// 1. Network Reachability
		auto errToText = [](RouterError e) -> std::string {
			switch (e)
			{
				case eRouterErrorClockSkew: return "Clock skew";
				case eRouterErrorOffline: return "Offline";
				case eRouterErrorSymmetricNAT: return "Symmetric NAT";
				case eRouterErrorFullConeNAT: return "Full cone NAT";
				case eRouterErrorNoDescriptors: return "No descriptors";
				default: return "Router error";
			}
		};
		RouterError activeErr = (hasV4 && err4 != eRouterErrorNone) ? err4 : ((hasV6 && err6 != eRouterErrorNone) ? err6 : eRouterErrorNone);
		bool anyOK = (hasV4 && st4 == eRouterStatusOK) || (hasV6 && st6 == eRouterStatusOK);
		bool anyFW = (hasV4 && st4 == eRouterStatusFirewalled) || (hasV6 && st6 == eRouterStatusFirewalled);
		if (activeErr != eRouterErrorNone)
		{
			bool transientBootErr = booting && (activeErr == eRouterErrorNoDescriptors || activeErr == eRouterErrorOffline);
			// NAT types only limit inbound reachability: the router keeps working through introducers
			bool natLimited = (activeErr == eRouterErrorSymmetricNAT || activeErr == eRouterErrorFullConeNAT);
			if (transientBootErr)
				h.checks.push_back ({"Network", "info", "Bootstrapping..."});
			else if (natLimited)
				h.checks.push_back ({"Network", "warn", errToText (activeErr) + " - forward the router port (UDP+TCP) or enable UPnP"});
			else
				h.checks.push_back ({"Network", "err", errToText (activeErr)});
		}
		else if (anyOK)
			h.checks.push_back ({"Network", "ok", "Reachable (OK)"});
		else if (anyFW)
			h.checks.push_back ({"Network", "warn", "Firewalled"});
		else
			h.checks.push_back ({"Network", booting ? "info" : "warn", booting ? "Testing..." : "Unknown"});

		// 2. Tunnel creation success rate
		int tcsr = i2p::tunnel::tunnels.GetTunnelCreationSuccessRate ();
		if (tcsr >= 40)
			h.checks.push_back ({"TCSR", "ok", std::to_string (tcsr) + "%"});
		else if (tcsr >= 15)
			h.checks.push_back ({"TCSR", booting ? "info" : "warn", std::to_string (tcsr) + "%"});
		else
			h.checks.push_back ({"TCSR", booting ? "info" : "err", std::to_string (tcsr) + "%"});

		// 3. Peers & NetDB
		size_t routers = i2p::data::netdb.GetNumRouters ();
		size_t peers = i2p::transport::transports.GetNumPeers ();
		std::string peerDetail = std::to_string (peers) + " peers / " + std::to_string (routers) + " routers";
		if (routers >= 50 && peers >= 5)
			h.checks.push_back ({"Peers & NetDB", "ok", peerDetail});
		else if (routers >= 10 || peers >= 1)
			h.checks.push_back ({"Peers & NetDB", booting ? "info" : "warn", peerDetail});
		else
			h.checks.push_back ({"Peers & NetDB", booting ? "info" : "err", peerDetail});

		// 4. Transit & Queues
		int cong = i2p::tunnel::tunnels.GetCongestionLevel ();
		size_t qSize = i2p::tunnel::tunnels.GetQueueSize ();
		size_t tbmQ = i2p::tunnel::tunnels.GetTBMQueueSize ();
		if (cong < 85 && qSize < 500 && tbmQ < 100)
			h.checks.push_back ({"Load", "ok", std::to_string (cong) + "% transit cap"});
		else
			h.checks.push_back ({"Load", "warn", "Congestion " + std::to_string (cong) + "% (Q:" + std::to_string (qSize) + ")"});

		// 5. Client tunnels
		size_t clientTunnels = i2p::tunnel::tunnels.CountInboundTunnels () + i2p::tunnel::tunnels.CountOutboundTunnels ();
		if (clientTunnels > 0)
			h.checks.push_back ({"Client Tunnels", "ok", std::to_string (clientTunnels) + " active"});
		else
			h.checks.push_back ({"Client Tunnels", booting ? "info" : "warn", "Building..."});

		bool hasHardErr = false, hasWarn = false, hasInfo = false;
		for (const auto& c : h.checks)
		{
			if (c.status == "err") hasHardErr = true;
			else if (c.status == "warn") hasWarn = true;
			else if (c.status == "info") hasInfo = true;
		}
		if (hasHardErr)
		{
			h.overall = "error";
			h.headline = "Action Needed";
			h.summary = "One or more router health checks reported an error.";
		}
		else if (booting && (hasInfo || hasWarn))
		{
			h.overall = "starting";
			h.headline = "Starting Up";
			h.summary = "Router is bootstrapping tunnels and peer connections.";
		}
		else if (hasWarn)
		{
			h.overall = "degraded";
			h.headline = "Running (Degraded)";
			h.summary = "Router is online, but one or more checks need attention.";
		}
		else
		{
			h.overall = "ok";
			h.headline = "All Good";
			h.summary = "Router is healthy, reachable, and building tunnels normally.";
		}
		return h;
	}

	struct ProcessStats
	{
		uint64_t rssKB = 0;
		int openFds = -1;
	};

	static ProcessStats GetProcessStats ()
	{
		ProcessStats ps;
#ifdef __linux__
		std::ifstream st ("/proc/self/status");
		std::string line;
		while (std::getline (st, line))
		{
			if (line.starts_with ("VmRSS:"))
			{
				std::istringstream iss (line.substr (6));
				iss >> ps.rssKB;
				break;
			}
		}
		std::error_code ec;
		int cnt = 0;
		for (const auto& entry : std::filesystem::directory_iterator ("/proc/self/fd", ec))
		{
			(void)entry;
			cnt++;
		}
		if (!ec) ps.openFds = cnt;
#endif
		return ps;
	}

	struct TorrentsSummary
	{
		bool enabled = false;
		size_t total = 0;
		size_t downloading = 0;
		size_t seeding = 0;
		uint64_t downBps = 0;
		uint64_t upBps = 0;
		uint16_t webPort = 0;
		std::string webPath; // e.g. "/torrents" or ""
	};

	static TorrentsSummary GetTorrentsSummary ()
	{
		TorrentsSummary ts;
#ifndef NO_TORRENTS
		auto tunnels = i2p::client::context.GetTorrentsTunnels ();
		auto rpcServers = i2p::client::context.GetTorrentsRPCServers ();
		if (!tunnels.empty ())
		{
			ts.enabled = true;
			for (const auto& [ident, tunnel] : tunnels)
			{
				if (!tunnel) continue;
				for (const auto& t : tunnel->GetTorrents ())
				{
					if (!t) continue;
					ts.total++;
					auto st = t->GetStatus ();
					if (st == i2p::torrents::eTorrentStatusDownloading) ts.downloading++;
					else if (st == i2p::torrents::eTorrentStatusSeeding) ts.seeding++;
					ts.downBps += t->GetDownloadRate ();
					ts.upBps += t->GetUploadRate ();
				}
				if (ts.webPort == 0 && tunnel->SupportsWeb ())
				{
					for (const auto& [port, srv] : rpcServers)
					{
						if (!srv) continue;
						auto [ep, path] = srv->GetTunnelEndpoint (tunnel);
						if (!path.empty () && path.ends_with ("/rpc"))
						{
							ts.webPort = port;
							ts.webPath = path.substr (0, path.size () - 4);
							break;
						}
					}
				}
			}
		}
#endif
		return ts;
	}

	static std::string BuildTorrentsWebLinkAttrs (uint16_t rpcPort, const std::string& webPath)
	{
		// Works both behind HTTPS/HTTP reverse proxies (standard port -> relative path)
		// and direct LAN access on non-standard webconsole port (switches port to rpcPort).
		// console.js switches the link to rpcPort on direct access
		std::string rel = webPath + "/web/";
		return "href=\"" + HtmlEscape (rel) + "\" data-torrents-port=\"" + std::to_string (rpcPort)
			+ "\" target=\"_blank\" rel=\"noopener noreferrer\"";
	}

	// progress bar as SVG geometry: no inline style attribute needed (strict CSP)
	static std::string RenderBarSVG (const char * id, double pct, const char * level)
	{
		pct = std::min (100.0, std::max (0.0, pct));
		std::ostringstream oss;
		oss.imbue (std::locale::classic ());
		oss << std::fixed << std::setprecision (1);
		oss << "<svg class=\"bar-svg\" viewBox=\"0 0 100 10\" preserveAspectRatio=\"none\" aria-hidden=\"true\">"
			<< "<rect id=\"" << id << "\" class=\"bar-fill " << level << "\" x=\"0\" y=\"0\" height=\"10\" width=\"" << pct << "\"/></svg>";
		return oss.str ();
	}

	static std::string RenderSparklineSVG (const std::vector<double>& values, const std::string& strokeColor, double fixedMax = 0.0)
	{
		const double w = 320.0, h = 68.0, pad = 4.0;
		std::ostringstream oss;
		oss.imbue (std::locale::classic ());
		oss << std::fixed << std::setprecision (1);
		oss << "<svg class=\"spark-svg\" viewBox=\"0 0 320 68\" preserveAspectRatio=\"none\">";
		if (values.empty ())
		{
			oss << "<line x1=\"0\" y1=\"64\" x2=\"320\" y2=\"64\" stroke=\"" << strokeColor << "\" stroke-opacity=\"0.3\" stroke-width=\"1.5\"/></svg>";
			return oss.str ();
		}
		double maxV = fixedMax;
		for (double v : values)
			if (v > maxV) maxV = v;
		if (maxV <= 0.0) maxV = 1.0;

		std::ostringstream pts, area;
		pts.imbue (std::locale::classic ());
		area.imbue (std::locale::classic ());
		pts << std::fixed << std::setprecision (1);
		area << std::fixed << std::setprecision (1);

		size_t n = values.size ();
		area << "0," << h << " ";
		for (size_t i = 0; i < n; ++i)
		{
			double x = (n == 1) ? w : (w * (double)i / (double)(n - 1));
			double norm = std::min (1.0, std::max (0.0, values[i] / maxV));
			double y = h - pad - norm * (h - 2.0 * pad);
			pts << x << "," << y << " ";
			area << x << "," << y << " ";
		}
		area << w << "," << h;

		oss << "<polygon points=\"" << area.str () << "\" fill=\"" << strokeColor << "\" fill-opacity=\"0.16\"/>";
		oss << "<polyline points=\"" << pts.str () << "\" fill=\"none\" stroke=\"" << strokeColor << "\" stroke-width=\"2\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>";
		oss << "</svg>";
		return oss.str ();
	}

	static std::string ConvertTime (uint64_t time)
	{
		struct tm caltime;
		lldiv_t divTime = lldiv(time, 1000);
		time_t t = divTime.quot;
#ifdef _WIN32
		localtime_s(&caltime, &t);
#else
		localtime_r(&t, &caltime);
#endif
		char date[128];
		snprintf(date, sizeof(date), "%02d/%02d/%d %02d:%02d:%02d.%03lld", caltime.tm_mday, caltime.tm_mon + 1, caltime.tm_year + 1900, caltime.tm_hour, caltime.tm_min, caltime.tm_sec, divTime.rem);
		return date;
	}

	static void ShowUptime (std::stringstream& s, int seconds)
	{
		int num;

		if ((num = seconds / 86400) > 0) {
			s << ntr("%d day", "%d days", num, num) << ", ";
			seconds -= num * 86400;
		}
		if ((num = seconds / 3600) > 0) {
			s << ntr("%d hour", "%d hours", num, num) << ", ";
			seconds -= num * 3600;
		}
		if ((num = seconds / 60) > 0) {
			s << ntr("%d minute", "%d minutes", num, num) << ", ";
			seconds -= num * 60;
		}
		s << ntr("%d second", "%d seconds", seconds, seconds);
	}

	static void ShowTraffic (std::stringstream& s, uint64_t bytes)
	{
		s << std::fixed << std::setprecision(2);
		auto numKBytes = (double) bytes / 1024;
		if (numKBytes < 1024)
			/* Kibibyte */
			s << numKBytes << " KiB";
		else if (numKBytes < 1024 * 1024)
			/* Mebibyte */
			s << (numKBytes / 1024) << " MiB" ;
		else
			/* Gibibyte */
			s << (numKBytes / 1024 / 1024) << " GiB";
	}

	static void ShowTunnelDetails (std::stringstream& s, enum i2p::tunnel::TunnelState eState, bool explr, int bytes)
	{
		std::string state;
		std::string_view stateText;
		switch (eState)
		{
			case i2p::tunnel::eTunnelStateBuildReplyReceived :
			case i2p::tunnel::eTunnelStatePending     : state = "building";    break;
			case i2p::tunnel::eTunnelStateBuildFailed : state = "failed"; stateText = "declined"; break;
			case i2p::tunnel::eTunnelStateTestFailed  : state = "failed"; stateText = "test failed";  break;
			case i2p::tunnel::eTunnelStateFailed      : state = "failed";      break;
			case i2p::tunnel::eTunnelStateExpiring    : state = "expiring";    break;
			case i2p::tunnel::eTunnelStateEstablished : state = "established"; break;
			default: state = "unknown"; break;
		}
		if (stateText.empty ()) stateText = tr(state);

		s << "<span class=\"tunnel " << state << "\"> " << stateText << ((explr) ? " (" + std::string(tr("exploratory")) + ")" : "") << "</span>, "; // TODO:
		ShowTraffic(s, bytes);
		s << "\r\n";
	}

	static void SetLogLevel (const std::string& level)
	{
		if (level == "none" || level == "critical" || level == "error" || level == "warn" || level == "info" || level == "debug")
			i2p::log::Logger().SetLogLevel(level);
		else {
			LogPrint(eLogError, "HTTPServer: Unknown loglevel set attempted");
			return;
		}
		i2p::log::Logger().Reopen ();
	}

	static void ShowPageHead (std::stringstream& s, std::string_view activePage = "")
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		std::string theme; i2p::config::GetOption("http.theme", theme);

		if (theme != "light" && theme != "dark" && theme != "system" && theme != "black" && theme != "white")
			LoadExtCSS(theme);
		else
			LoadExtCSS();

		// Page language
		std::string currLang = i2p::client::context.GetLanguage ()->GetLanguage();
		auto it = i2p::i18n::languages.find(currLang);
		if (it == i2p::i18n::languages.end())
			it = i2p::i18n::languages.find("english");
		std::string langCode = it->second.ShortCode;
		bool rtl = i2p::client::context.GetLanguage ()->GetRTL();

		std::string dataTheme = (theme == "dark" || theme == "light" || theme == "black" || theme == "white") ? theme : "system";
		auto health = EvaluateRouterHealth ();
		std::string healthPillClass = "pill-ok";
		if (health.overall == "starting") healthPillClass = "pill-info";
		else if (health.overall == "degraded") healthPillClass = "pill-warn";
		else if (health.overall == "error") healthPillClass = "pill-err";

		s <<
			"<!DOCTYPE html>\r\n"
			"<html lang=\"" << langCode << "\" data-theme=\"" << HtmlEscape (dataTheme) << "\"" << (rtl ? " dir=\"rtl\"" : "") << ">\r\n"
			"<head>\r\n"
			"  <meta charset=\"UTF-8\">\r\n"
			"  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\r\n"
			"  <link rel=\"shortcut icon\" href=\"" << itoopieFavicon << "\">\r\n"
			"  <title>" << tr(/* tr: Webconsole page title */ "Purple I2P Webconsole") << "</title>\r\n";
		if (activePage.empty () && g_RefreshInterval.load () > 0)
			s << "  <noscript><meta http-equiv=\"refresh\" content=\"" << g_RefreshInterval.load () << "\"></noscript>\r\n";
		GetStyles(s);
		s <<
			"</head>\r\n"
			"<body>\r\n"
			"<header class=\"topbar\">\r\n"
			"  <div class=\"brand\"><a href=\"" << webroot << "\"><b>i2pd</b> console</a>"
			" <span class=\"brand-badge\">v" VERSION "</span></div>\r\n"
			"  <div class=\"topbar-meta\">\r\n"
			"    <span id=\"top-health-pill\" class=\"pill " << healthPillClass << "\">" << HtmlEscape (health.headline) << "</span>\r\n"
			"    <span class=\"pill pill-muted\">" << (i2p::context.IsFloodfill () ? "Floodfill" : "Standard") << "</span>\r\n"
			"  </div>\r\n"
			"</header>\r\n"
			"<div class=\"wrapper\">\r\n"
			"<nav class=\"menu\">\r\n";

		auto navLink = [&](std::string_view page, std::string_view label) {
			bool isActive = (activePage == page);
			s << "  <a" << (isActive ? " class=\"active\"" : "") << " href=\"" << webroot;
			if (!page.empty ()) s << "?page=" << page;
			s << "\">" << label << "</a>\r\n";
		};

		navLink ("", tr("Main page"));
		navLink (HTTP_PAGE_COMMANDS, tr("Settings & commands"));
		navLink (HTTP_PAGE_LOGS, "Logs");
		s << "  <div class=\"menu-sep\"></div>\r\n";
		navLink (HTTP_PAGE_LOCAL_DESTINATIONS, tr("Local Destinations"));
		if (i2p::context.IsFloodfill ())
			navLink (HTTP_PAGE_LEASESETS, tr("LeaseSets"));
		navLink (HTTP_PAGE_TUNNELS, tr("Tunnels"));
		if (i2p::context.AcceptsTunnels () || i2p::tunnel::tunnels.CountTransitTunnels())
			navLink (HTTP_PAGE_TRANSIT_TUNNELS, tr("Transit Tunnels"));
		navLink (HTTP_PAGE_TRANSPORTS, tr("Transports"));
		navLink (HTTP_PAGE_I2P_TUNNELS, tr("I2P tunnels"));
		navLink (HTTP_PAGE_ADDRESSBOOK, tr("Address book"));
		if (i2p::client::context.GetSAMBridge ())
			navLink (HTTP_PAGE_SAM_SESSIONS, tr("SAM sessions"));

		auto tsum = GetTorrentsSummary ();
		if (tsum.enabled && tsum.webPort)
		{
			s << "  <div class=\"menu-sep\"></div>\r\n";
			s << "  <a " << BuildTorrentsWebLinkAttrs (tsum.webPort, tsum.webPath) << ">Torrents Web UI &#8599;</a>\r\n";
		}

		s <<
			"</nav>\r\n\r\n"
			"<main class=\"content\">\r\n\r\n";
	}

	static void ShowPageTail (std::stringstream& s)
	{
		s <<
			"</main>\r\n</div>\r\n"
			"</body>\r\n"
			"</html>\r\n";
	}

	static void ShowError(std::stringstream& s, std::string_view string)
	{
		s << "<b>" << tr("ERROR") << ":</b>&nbsp;" << string << "<br>\r\n";
	}

	static void ShowNetworkStatus (std::stringstream& s, RouterStatus status, bool testing, RouterError error)
	{
		switch (status)
		{
			case eRouterStatusOK: s << tr("OK"); break;
			case eRouterStatusFirewalled: s << tr("Firewalled"); break;
			case eRouterStatusUnknown: s << tr("Unknown"); break;
			case eRouterStatusProxy: s << tr("Proxy"); break;
			case eRouterStatusMesh: s << tr("Mesh"); break;
			case eRouterStatusStan: s << tr("Stan"); break;
			default: s << tr("Unknown");
		}
		if (testing)
			s << " (" << tr("Testing") << ")";
		if (error != eRouterErrorNone)
		{
			switch (error)
			{
				case eRouterErrorClockSkew:
					s << " - " << tr("Clock skew");
				break;
				case eRouterErrorOffline:
					s << " - " << tr("Offline");
				break;
				case eRouterErrorSymmetricNAT:
					s << " - " << tr("Symmetric NAT");
				break;
				case eRouterErrorFullConeNAT:
					s << " - " << tr("Full cone NAT");
				break;
				case eRouterErrorNoDescriptors:
					s << " - " << tr("No Descriptors");
				break;
				default: ;
			}
		}
	}

	void ShowStatus (std::stringstream& s, bool includeHiddenContent, i2p::http::OutputFormatEnum outputFormat)
	{
		if (outputFormat == OutputFormatEnum::forQtUi)
		{
			// Preserve compact HTML layout for Qt GUI status panel
			s << "<b>" << tr("Uptime") << ":</b> ";
			ShowUptime(s, i2p::context.GetUptime ());
			s << "<br>\r\n";
			if (i2p::context.SupportsV4 () || i2p::context.GetStatus () != eRouterStatusUnknown)
			{
				s << "<b>" << tr("Network status") << ":</b> ";
				ShowNetworkStatus (s, i2p::context.GetStatus (), i2p::context.GetTesting(), i2p::context.GetError ());
				s << "<br>\r\n";
			}
			if (i2p::context.SupportsV6 ())
			{
				s << "<b>" << tr("Network status v6") << ":</b> ";
				ShowNetworkStatus (s, i2p::context.GetStatusV6 (), i2p::context.GetTestingV6(), i2p::context.GetErrorV6 ());
				s << "<br>\r\n";
			}
			auto remains = Daemon.GetGracefulShutdownInterval ();
			if (remains > 0)
			{
				s << "<b>" << tr("Stopping in") << ":</b> ";
				ShowUptime(s, remains);
				s << "<br>\r\n";
			}
			auto family = i2p::context.GetFamily ();
			if (family.length () > 0)
				s << "<b>"<< tr("Family") << ":</b> " << HtmlEscape (family) << "<br>\r\n";
			s << "<b>" << tr("Tunnel creation success rate") << ":</b> " << i2p::tunnel::tunnels.GetTunnelCreationSuccessRate () << "%<br>\r\n";
			s << std::fixed << std::setprecision(2);
			s << "<b>" << tr("Received") << ":</b> ";
			ShowTraffic (s, i2p::transport::transports.GetTotalReceivedBytes ());
			s << " (" << ((double) i2p::transport::transports.GetInBandwidth15s () / 1024) << " KiB/s)<br>\r\n";
			s << "<b>" << tr("Sent") << ":</b> ";
			ShowTraffic (s, i2p::transport::transports.GetTotalSentBytes ());
			s << " (" << ((double) i2p::transport::transports.GetOutBandwidth15s () / 1024) << " KiB/s)<br>\r\n";
			s << "<b>" << tr("Transit") << ":</b> ";
			ShowTraffic (s, i2p::transport::transports.GetTotalTransitTransmittedBytes ());
			s << " (" << ((double) i2p::transport::transports.GetTransitBandwidth15s () / 1024) << " KiB/s)<br>\r\n";
			s << "<b>" << tr("Data path") << ":</b> " << HtmlEscape (i2p::fs::GetUTF8DataDir()) << "<br>\r\n";
			s << "<b>" << tr("Routers") << ":</b> " << i2p::data::netdb.GetNumRouters () << "&nbsp;&nbsp;&nbsp;";
			s << "<b>" << tr("Floodfills") << ":</b> " << i2p::data::netdb.GetNumFloodfills () << "&nbsp;&nbsp;&nbsp;";
			s << "<b>" << tr("LeaseSets") << ":</b> " << i2p::data::netdb.GetNumLeaseSets () << "<br>\r\n";
			size_t clientTunnelCount = i2p::tunnel::tunnels.CountOutboundTunnels() + i2p::tunnel::tunnels.CountInboundTunnels();
			s << "<b>" << tr("Client Tunnels") << ":</b> " << clientTunnelCount << "&nbsp;&nbsp;&nbsp;";
			s << "<b>" << tr("Transit Tunnels") << ":</b> " << i2p::tunnel::tunnels.CountTransitTunnels() << "<br>\r\n";
			return;
		}

		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		auto health = EvaluateRouterHealth ();
		int uptime = i2p::context.GetUptime ();
		int remains = Daemon.GetGracefulShutdownInterval ();
		int tcsr = i2p::tunnel::tunnels.GetTunnelCreationSuccessRate ();
		double preciseTcsr = i2p::tunnel::tunnels.GetPreciseTunnelCreationSuccessRate ();
		int totalTcsr = i2p::tunnel::tunnels.GetTotalTunnelCreationSuccessRate ();
		bool showTotalTCSR = false; i2p::config::GetOption("http.showTotalTCSR", showTotalTCSR);

		double inKBps = (double)i2p::transport::transports.GetInBandwidth15s () / 1024.0;
		double outKBps = (double)i2p::transport::transports.GetOutBandwidth15s () / 1024.0;
		double transitKBps = (double)i2p::transport::transports.GetTransitBandwidth15s () / 1024.0;
		uint64_t bwLimit = i2p::context.GetBandwidthLimit ();
		int shareRatio = i2p::context.GetShareRatio ();
		uint64_t transitLimit = i2p::context.GetTransitBandwidthLimit ();
		double bwPct = bwLimit > 0 ? std::min (100.0, (std::max (inKBps, outKBps) / (double)bwLimit) * 100.0) : 0.0;
		double transitPct = transitLimit > 0 ? std::min (100.0, (transitKBps / (double)transitLimit) * 100.0) : 0.0;

		size_t peers = i2p::transport::transports.GetNumPeers ();
		size_t routers = i2p::data::netdb.GetNumRouters ();
		size_t floodfills = i2p::data::netdb.GetNumFloodfills ();
		size_t leasesets = i2p::data::netdb.GetNumLeaseSets ();
		size_t clientTunnels = i2p::tunnel::tunnels.CountInboundTunnels () + i2p::tunnel::tunnels.CountOutboundTunnels ();
		size_t transitTunnels = i2p::tunnel::tunnels.CountTransitTunnels ();
		uint32_t maxTransit = i2p::tunnel::tunnels.GetMaxNumTransitTunnels ();
		int congestion = i2p::tunnel::tunnels.GetCongestionLevel ();
		size_t qSize = i2p::tunnel::tunnels.GetQueueSize ();
		size_t tbmQSize = i2p::tunnel::tunnels.GetTBMQueueSize ();
		auto procStats = GetProcessStats ();
		auto tsum = GetTorrentsSummary ();
		int refreshSec = g_RefreshInterval.load ();

		// 1. Health Banner ("All Good")
		s << "<section id=\"health-banner\" class=\"card health-banner health-" << health.overall << "\""
		  << " data-api=\"" << HtmlEscape (webroot) << "?page=" << HTTP_PAGE_API_STATS << "\" data-refresh=\"" << refreshSec << "\">\r\n"
		  << "  <div class=\"health-head\">\r\n"
		  << "    <div class=\"health-title\"><span class=\"health-dot\"></span>"
		  << "<span id=\"st-health-headline\">" << HtmlEscape (health.headline) << "</span></div>\r\n"
		  << "    <div class=\"live-ctrl\">\r\n"
		  << "      <span id=\"live-indicator\" class=\"pill pill-muted\">"
		  << (refreshSec > 0 ? ("Live &middot; " + std::to_string (refreshSec) + "s") : "Auto-refresh off") << "</span>\r\n"
		  << "      <button type=\"button\" id=\"btn-pause\" class=\"btn btn-sm\">" << (refreshSec > 0 ? "Pause" : "Resume") << "</button>\r\n"
		  << "      <a class=\"btn btn-sm\" href=\"" << webroot << "?page=" << HTTP_PAGE_COMMANDS << "\">Settings</a>\r\n"
		  << "    </div>\r\n"
		  << "  </div>\r\n"
		  << "  <div id=\"st-health-summary\" class=\"kpi-sub\">" << HtmlEscape (health.summary) << "</div>\r\n"
		  << "  <div id=\"st-health-checks\" class=\"health-checks\">\r\n";
		for (const auto& c : health.checks)
		{
			std::string pcls = "pill-" + c.status;
			s << "    <span class=\"pill " << pcls << "\"><strong>" << HtmlEscape (c.label) << ":</strong> " << HtmlEscape (c.detail) << "</span>\r\n";
		}
		s << "  </div>\r\n";
		if (remains > 0)
		{
			s << "  <div class=\"notice notice-err\"><strong>" << tr("Stopping in") << ":</strong> <span id=\"st-shutdown\">";
			ShowUptime (s, remains);
			s << "</span></div>\r\n";
		}
		s << "</section>\r\n";

		// 2. KPI Grid
		s << std::fixed << std::setprecision(2);
		s << "<div class=\"kpi-grid\">\r\n";

		// Uptime & Reachability card
		s << "  <div class=\"kpi-card\">\r\n"
		  << "    <div class=\"kpi-label\">" << tr("Uptime") << "</div>\r\n"
		  << "    <div class=\"kpi-value\" id=\"st-uptime\">";
		ShowUptime (s, uptime);
		s << "</div>\r\n    <div class=\"kpi-sub\">";
		if (i2p::context.SupportsV4 () || i2p::context.GetStatus () != eRouterStatusUnknown)
		{
			s << "IPv4: <strong id=\"st-net4\">";
			ShowNetworkStatus (s, i2p::context.GetStatus (), i2p::context.GetTesting (), i2p::context.GetError ());
			s << "</strong>";
		}
		if (i2p::context.SupportsV6 ())
		{
			s << " &middot; IPv6: <strong id=\"st-net6\">";
			ShowNetworkStatus (s, i2p::context.GetStatusV6 (), i2p::context.GetTestingV6 (), i2p::context.GetErrorV6 ());
			s << "</strong>";
		}
		s << "</div>\r\n  </div>\r\n";

		// Bandwidth card
		s << "  <div class=\"kpi-card\">\r\n"
		  << "    <div class=\"kpi-label\">Bandwidth (15s avg)</div>\r\n"
		  << "    <div class=\"kpi-value\"><span id=\"st-in\">" << inKBps << "</span> / <span id=\"st-out\">" << outKBps << "</span> <small class=\"unit-sm\">KiB/s</small></div>\r\n"
		  << "    <div class=\"kpi-sub\">Limit: " << (bwLimit >= 1000000 ? std::string("Unlimited") : (std::to_string (bwLimit) + " KiB/s"))
		  << " &middot; Share: " << shareRatio << "% &middot; Transit: <span id=\"st-transit\">" << transitKBps << "</span> KiB/s</div>\r\n"
		  << "    <div class=\"bar-wrap\" title=\"Bandwidth utilization\">" << RenderBarSVG ("bar-bw", bwPct, bwPct > 85 ? "warn" : "info") << "</div>\r\n"
		  << "  </div>\r\n";

		// TCSR card
		s << "  <div class=\"kpi-card\">\r\n"
		  << "    <div class=\"kpi-label\">" << tr("Tunnel creation success rate") << "</div>\r\n"
		  << "    <div class=\"kpi-value\" id=\"st-tcsr\">" << std::setprecision (1) << preciseTcsr << "%</div>\r\n"
		  << "    <div class=\"kpi-sub\">" << (showTotalTCSR ? ("Total since start: <strong id=\"st-tcsr-total\">" + std::to_string (totalTcsr) + "%</strong> &middot; ") : "")
		  << "Client: <strong id=\"st-ctun\">" << clientTunnels << "</strong> &middot; Transit: <strong id=\"st-ttun\">" << transitTunnels << "</strong>/" << maxTransit << "</div>\r\n"
		  << "    <div class=\"bar-wrap\">" << RenderBarSVG ("bar-tcsr", tcsr, tcsr >= 40 ? "ok" : (tcsr >= 15 ? "warn" : "err")) << "</div>\r\n"
		  << "  </div>\r\n";

		// Peers & NetDB card
		s << std::setprecision (2);
		s << "  <div class=\"kpi-card\">\r\n"
		  << "    <div class=\"kpi-label\">Peers &amp; NetDB</div>\r\n"
		  << "    <div class=\"kpi-value\"><span id=\"st-peers\">" << peers << "</span> <small class=\"unit-sm\">peers</small></div>\r\n"
		  << "    <div class=\"kpi-sub\">" << tr("Routers") << ": <strong id=\"st-routers\">" << routers << "</strong> &middot; "
		  << tr("Floodfills") << ": <strong id=\"st-ff\">" << floodfills << "</strong> &middot; "
		  << tr("LeaseSets") << ": <strong id=\"st-ls\">" << leasesets << "</strong></div>\r\n"
		  << "    <div class=\"bar-wrap\" title=\"Transit tunnel congestion\">" << RenderBarSVG ("bar-cong", congestion, congestion > 85 ? "err" : (congestion > 60 ? "warn" : "ok")) << "</div>\r\n"
		  << "  </div>\r\n";

		s << "</div>\r\n";

		// 3. Live History Sparklines (Pure SVG, updated live via JS when enabled)
		auto history = GetMetricsHistory ();
		std::vector<double> histIn, histOut, histTransit, histTcsr, histPeers, histTTun;
		histIn.reserve (history.size ());
		histOut.reserve (history.size ());
		histTransit.reserve (history.size ());
		histTcsr.reserve (history.size ());
		histPeers.reserve (history.size ());
		histTTun.reserve (history.size ());
		for (const auto& m : history)
		{
			histIn.push_back (m.inKBps);
			histOut.push_back (m.outKBps);
			histTransit.push_back (m.transitKBps);
			histTcsr.push_back (m.tcsr);
			histPeers.push_back ((double)m.peers);
			histTTun.push_back ((double)m.transitTunnels);
		}
		s << "<section class=\"card\">\r\n"
		  << "  <div class=\"card-title\"><span>Live History (up to 60 min)</span>"
		  << "<span id=\"st-samples\" class=\"mono-sm\">" << history.size () << " samples</span></div>\r\n"
		  << "  <div class=\"chart-grid\">\r\n"
		  << "    <div class=\"chart-box\"><div class=\"chart-head\"><strong>Inbound (KiB/s)</strong><span id=\"ch-in-val\">" << inKBps << " KiB/s</span></div>"
		  << "<div id=\"ch-in-svg\">" << RenderSparklineSVG (histIn, "#38bdf8") << "</div></div>\r\n"
		  << "    <div class=\"chart-box\"><div class=\"chart-head\"><strong>Outbound (KiB/s)</strong><span id=\"ch-out-val\">" << outKBps << " KiB/s</span></div>"
		  << "<div id=\"ch-out-svg\">" << RenderSparklineSVG (histOut, "#a78bfa") << "</div></div>\r\n"
		  << "    <div class=\"chart-box\"><div class=\"chart-head\"><strong>Transit (KiB/s)</strong><span id=\"ch-tr-val\">" << transitKBps << " KiB/s</span></div>"
		  << "<div id=\"ch-tr-svg\">" << RenderSparklineSVG (histTransit, "#22c55e") << "</div></div>\r\n"
		  << "    <div class=\"chart-box\"><div class=\"chart-head\"><strong>Tunnel Success Rate (%)</strong><span id=\"ch-tcsr-val\">" << std::setprecision (1) << preciseTcsr << "%</span></div>"
		  << "<div id=\"ch-tcsr-svg\">" << RenderSparklineSVG (histTcsr, "#f59e0b", 100.0) << "</div></div>\r\n"
		  << "  </div>\r\n"
		  << "</section>\r\n";

		// 4. Two-column Traffic/System & Services/Torrents details
		s << std::setprecision (2);
		s << "<div class=\"two-col\">\r\n";

		// Left: Traffic totals & Router queues/resources
		s << "  <section class=\"card\">\r\n"
		  << "    <div class=\"card-title\"><span>Traffic &amp; Resources</span></div>\r\n"
		  << "    <table class=\"kv-table\">\r\n"
		  << "      <tr><td>" << tr("Received") << " (total)</td><td id=\"st-tot-in\">";
		ShowTraffic (s, i2p::transport::transports.GetTotalReceivedBytes ());
		s << "</td></tr>\r\n"
		  << "      <tr><td>" << tr("Sent") << " (total)</td><td id=\"st-tot-out\">";
		ShowTraffic (s, i2p::transport::transports.GetTotalSentBytes ());
		s << "</td></tr>\r\n"
		  << "      <tr><td>" << tr("Transit") << " (total)</td><td id=\"st-tot-tr\">";
		ShowTraffic (s, i2p::transport::transports.GetTotalTransitTransmittedBytes ());
		s << "</td></tr>\r\n"
		  << "      <tr><td>Transit Bandwidth Share</td><td>" << shareRatio << "% (" << transitLimit << " KiB/s &middot; " << (int)transitPct << "% used)</td></tr>\r\n"
		  << "      <tr><td>Tunnel / TBM Queues</td><td id=\"st-queues\">" << qSize << " / " << tbmQSize << " (congestion " << congestion << "%)</td></tr>\r\n";
		if (procStats.rssKB > 0)
		{
			s << "      <tr><td>Process Memory (RSS)</td><td id=\"st-rss\">" << ((double)procStats.rssKB / 1024.0) << " MiB";
			if (procStats.openFds >= 0) s << " &middot; " << procStats.openFds << " FDs";
			s << "</td></tr>\r\n";
		}
		s << "    </table>\r\n"
		  << "  </section>\r\n";

		// Right: Services & Torrents
		bool httpproxy  = i2p::client::context.GetHttpProxy ()         ? true : false;
		bool socksproxy = i2p::client::context.GetSocksProxy ()        ? true : false;
		bool bob        = i2p::client::context.GetBOBCommandChannel () ? true : false;
		bool sam        = i2p::client::context.GetSAMBridge ()         ? true : false;
		bool i2cp       = i2p::client::context.GetI2CPServer ()        ? true : false;
		bool i2pcontrol = false; i2p::config::GetOption("i2pcontrol.enabled", i2pcontrol);

		s << "  <section class=\"card\">\r\n"
		  << "    <div class=\"card-title\"><span>" << tr("Services") << "</span></div>\r\n"
		  << "    <div class=\"services-grid\">\r\n";
		auto svcPill = [&](const char* name, bool on) {
			s << "      <span class=\"pill " << (on ? "pill-ok" : "pill-muted") << "\">" << name << ": " << (on ? tr("Enabled") : tr("Disabled")) << "</span>\r\n";
		};
		svcPill ("HTTP Proxy", httpproxy);
		svcPill ("SOCKS Proxy", socksproxy);
		svcPill ("SAM", sam);
		svcPill ("BOB", bob);
		svcPill ("I2CP", i2cp);
		svcPill ("I2PControl", i2pcontrol);
		svcPill ("Transit", i2p::context.AcceptsTunnels ());
		svcPill ("Floodfill", i2p::context.IsFloodfill ());
		s << "    </div>\r\n";

		if (tsum.enabled)
		{
			s << "    <div class=\"sub-section\">\r\n"
			  << "      <div class=\"card-title mb-8\"><span>Torrents</span>";
			if (tsum.webPort)
				s << "<a class=\"btn btn-sm btn-primary\" " << BuildTorrentsWebLinkAttrs (tsum.webPort, tsum.webPath) << ">Open Web UI &#8599;</a>";
			s << "</div>\r\n"
			  << "      <div class=\"kpi-sub\" id=\"st-torrents\">"
			  << "Total: <strong>" << tsum.total << "</strong> &middot; Downloading: <strong>" << tsum.downloading
			  << "</strong> &middot; Seeding: <strong>" << tsum.seeding << "</strong> &middot; Rate: <strong>"
			  << ((double)tsum.downBps / 1024.0) << "</strong> &darr; / <strong>" << ((double)tsum.upBps / 1024.0) << "</strong> &uarr; KiB/s</div>\r\n"
			  << "    </div>\r\n";
		}
		s << "  </section>\r\n"
		  << "</div>\r\n";

		// 5. Collapsible Router Identity & External Addresses
		auto family = i2p::context.GetFamily ();
		s << "<section class=\"card\">\r\n"
		  << "  <div class='slide'><label for=\"slide-info\">" << tr("Router details &amp; external addresses (click to toggle)") << "</label>\r\n"
		  << "  <input type=\"checkbox\" id=\"slide-info\" />\r\n"
		  << "  <div class=\"slidecontent\">\r\n"
		  << "    <table class=\"kv-table\">\r\n"
		  << "      <tr><td>" << tr("Version") << "</td><td>" VERSION " (" I2P_VERSION ")</td></tr>\r\n"
		  << "      <tr><td>" << tr("Data path") << "</td><td>" << HtmlEscape (i2p::fs::GetUTF8DataDir ()) << "</td></tr>\r\n";
		if (!family.empty ())
			s << "      <tr><td>" << tr("Family") << "</td><td>" << HtmlEscape (family) << "</td></tr>\r\n";
		if (includeHiddenContent)
		{
			s << "      <tr><td>" << tr("Router Ident") << "</td><td>" << i2p::context.GetRouterInfo ().GetIdentHashBase64 () << "</td></tr>\r\n"
			  << "      <tr><td>" << tr("Router Caps") << "</td><td>" << HtmlEscape (i2p::context.GetRouterInfo ().GetProperty ("caps")) << "</td></tr>\r\n";
		}
		s << "    </table>\r\n";
		if (includeHiddenContent)
		{
			auto addresses = i2p::context.GetRouterInfo ().GetAddresses ();
			if (addresses)
			{
				s << "    <div class=\"mt-10\"><strong>" << tr("Our external address") << ":</strong></div>\r\n"
				  << "    <table class=\"extaddr\"><tbody>\r\n";
				for (const auto& address : *addresses)
				{
					if (!address) continue;
					s << "      <tr><td>";
					switch (address->transportStyle)
					{
						case i2p::data::RouterInfo::eTransportNTCP2: s << "NTCP2"; break;
						case i2p::data::RouterInfo::eTransportSSU2: s << "SSU2"; break;
						default: s << tr("Unknown");
					}
					bool v6 = address->IsV6 ();
					if (v6)
					{
						if (address->IsV4 ()) s << "v4";
						s << "v6";
					}
					s << "</td><td>";
					if (address->published)
						s << (v6 ? "[" : "") << address->host.to_string () << (v6 ? "]:" : ":") << address->port;
					else
					{
						s << tr("supported");
						if (address->port) s << " :" << address->port;
					}
					s << "</td></tr>\r\n";
				}
				s << "    </tbody></table>\r\n";
			}
		}
		s << "  </div></div>\r\n"
		  << "</section>\r\n";

		// 6. live updates (KPIs, health banner, charts) are done by console.js using data-api/data-refresh
	}

	void ShowLocalDestinations (std::stringstream& s)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		s << "<b>" << tr("Local Destinations") << ":</b><br>\r\n<div class=\"list\">\r\n";
		for (auto& it: i2p::client::context.GetDestinationsList ())
		{
			auto ident = it.second->GetIdentHash ();
			s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
			s << i2p::client::context.GetAddressBook ().ToAddress(ident) << "</a></div>\r\n" << std::endl;
		}
		s << "</div>\r\n<br>\r\n";

		auto i2cpServer = i2p::client::context.GetI2CPServer ();
		auto i2cpSessions = i2cpServer ? i2cpServer->GetSessionsList () : std::vector<std::pair<uint16_t, std::shared_ptr<i2p::client::I2CPSession> > > ();
		if (!i2cpSessions.empty ())
		{
			s << "<br><b>I2CP "<< tr("Local Destinations") << ":</b><br>\r\n<div class=\"list\">\r\n";
			for (auto& it: i2cpSessions)
			{
				auto dest = it.second->GetDestination ();
				if (dest)
				{
					auto ident = dest->GetIdentHash ();
					auto& name = dest->GetNickname ();
					s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_I2CP_LOCAL_DESTINATION << "&i2cp_id=" << it.first << "\">[ ";
					s << HtmlEscape (name) << " ]</a> &#8660; " << i2p::client::context.GetAddressBook ().ToAddress(ident) <<"</div>\r\n" << std::endl;
				}
			}
			s << "</div>\r\n<br>\r\n";
		}
	}

	static void ShowHop(std::stringstream& s, const i2p::data::IdentityEx& ident)
	{
		auto identHash = ident.GetIdentHash();
		auto router = i2p::data::netdb.FindRouter(identHash);
		s << i2p::data::GetIdentHashAbbreviation(identHash);
		if (router)
			s << "<small class=\"bwcap\"> " << router->GetBandwidthCap() << "</small>";
	}

	static void ShowLeaseSetDestination (std::stringstream& s, std::shared_ptr<const i2p::client::LeaseSetDestination> dest, uint32_t token)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		s << "<b>Base32:</b><br>\r\n<textarea readonly cols=\"80\" rows=\"1\">";
		s << dest->GetIdentHash ().ToBase32 () << "</textarea><br>\r\n<br>\r\n";

		s << "<b>Base64:</b><br>\r\n<textarea readonly cols=\"80\" rows=\"8\">";
		s << dest->GetIdentity ()->ToBase64 () << "</textarea><br>\r\n<br>\r\n";

		if (dest->IsEncryptedLeaseSet ())
		{
			i2p::data::BlindedPublicKey blinded (dest->GetIdentity (), dest->IsPerClientAuth ());
			s << "<div class='slide'><label for='slide-b33'><b>" << tr("Encrypted B33 address") << ":</b></label>\r\n";
			s << "<input type=\"checkbox\" id=\"slide-b33\" />\r\n";
			s << "<div class=\"slidecontent\">\r\n";
			s << blinded.ToB33 () << ".b32.i2p<br>\r\n";
			s << "</div>\r\n</div>\r\n";
		}

		if (dest->IsPublic() && token && !dest->IsEncryptedLeaseSet ())
		{
			std::string webroot; i2p::config::GetOption("http.webroot", webroot);
			s << "<div class='slide'><label for='slide-regaddr'><b>" << tr("Address registration line") << "</b></label>\r\n"
			     "<input type=\"checkbox\" id=\"slide-regaddr\" />\r\n"
			     "<div class=\"slidecontent\">\r\n"
			     "<form method=\"post\" action=\"" << webroot << "\">\r\n"
			     "  <input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_GET_REG_STRING << "\">\r\n"
			     "  <input type=\"hidden\" name=\"token\" value=\"" << token << "\">\r\n"
			     "  <input type=\"hidden\" name=\"b32\" value=\"" << dest->GetIdentHash ().ToBase32 () << "\">\r\n"
			     "  <b>" << tr("Domain") << ":</b>\r\n<input type=\"text\" maxlength=\"67\" name=\"name\" placeholder=\"domain.i2p\" required>\r\n"
			     "  <button type=\"submit\">" << tr("Generate") << "</button>\r\n"
			     "</form>\r\n"
			     "<small>" << tr("<b>Note:</b> result string can be used only for registering 2LD domains (example.i2p). For registering subdomains please use i2pd-tools.") << "</small>\r\n"
			     "</div>\r\n</div>\r\n<br>\r\n";
		}

		if (dest->GetNumRemoteLeaseSets())
		{
			s << "<div class='slide'><label for='slide-lease'><b>" << tr("LeaseSets") << ":</b> <i>" << dest->GetNumRemoteLeaseSets ()
			  << "</i></label>\r\n<input type=\"checkbox\" id=\"slide-lease\" />\r\n"
			  << "<div class=\"slidecontent\">\r\n"
			  << "<table>\r\n<thead><tr>"
			  << "<th>" << tr("Address") << "</th>"
			  << "<th class=\"col-btn\">&nbsp;</th>" // LeaseSet expiration button column
			  << "<th>" << tr("Type") << "</th>"
			  << "<th>" << tr("EncType") << "</th>"
			  << "</tr></thead>\r\n<tbody class=\"tableitem\">";
			for(auto& it: dest->GetLeaseSetsList ())
			{
				s << "<tr>"
				  << "<td>" << it->GetIdentHash ().ToBase32 () << "</td>"
				  << "<td><form class=\"inline-form\" method=\"post\" action=\"" << webroot << "\">"
				  << "<input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_EXPIRELEASE << "\">"
				  << "<input type=\"hidden\" name=\"b32\" value=\"" << dest->GetIdentHash ().ToBase32 () << "\">"
				  << "<input type=\"hidden\" name=\"lease\" value=\"" << it->GetIdentHash ().ToBase32 () << "\">"
				  << "<input type=\"hidden\" name=\"token\" value=\"" << token << "\">"
				  << "<button type=\"submit\" class=\"icon-btn\" title=\"" << tr("Expire LeaseSet") << "\" aria-label=\"" << tr("Expire LeaseSet") << "\">&#10008;</button></form></td>"
				  << "<td>" << (int)it->GetStoreType () << "</td>";
				if (!it->IsIncompatibleCrypto ())
					s << "<td>" << (int)it->GetEncryptionType () <<"</td>";
				else
					s << "<td>n/a</td>";
				s << "</tr>\r\n";
			}
			s << "</tbody>\r\n</table>\r\n";
			s << "</div>\r\n</div>\r\n<br>\r\n";
		} else
			s << "<b>" << tr("LeaseSets") << ":</b> <i>0</i><br>\r\n<br>\r\n";

		auto pool = dest->GetTunnelPool ();
		if (pool)
		{
			s << "<b>" << tr("Inbound tunnels") << ":</b><br>\r\n<div class=\"list\">\r\n";
			for (auto & it : pool->GetInboundTunnelsList ()) {
				s << "<div class=\"listitem\">";
				// for each tunnel hop if not zero-hop
				if (it->GetNumHops ())
				{
					it->VisitTunnelHops(
						[&s](std::shared_ptr<const i2p::data::IdentityEx> hopIdent)
						{
							s << "&#8658; ";
							ShowHop(s, *hopIdent);
							s << " ";
						}
					);
				}
				s << "&#8658; " << it->GetTunnelID () << ":me";
				if (it->LatencyIsKnown())
					s << " ( " << tr(/* tr: Milliseconds */ "%dms", it->GetMeanLatency()) << " )";
				ShowTunnelDetails(s, it->GetState (), false, it->GetNumReceivedBytes ());
				s << "</div>\r\n";
			}
			s << "</div>\r\n<br>\r\n";
			s << "<b>" << tr("Outbound tunnels") << ":</b><br>\r\n<div class=\"list\">\r\n";
			for (auto & it : pool->GetOutboundTunnelsList ()) {
				s << "<div class=\"listitem\">";
				s << it->GetTunnelID () << ":me &#8658;";
				// for each tunnel hop if not zero-hop
				if (it->GetNumHops ())
				{
					it->VisitTunnelHops(
						[&s](std::shared_ptr<const i2p::data::IdentityEx> hopIdent)
						{
							s << " ";
							ShowHop(s, *hopIdent);
							s << " &#8658;";
						}
					);
				}
				if (it->LatencyIsKnown())
					s << " ( " << tr("%dms", it->GetMeanLatency()) << " )";
				ShowTunnelDetails(s, it->GetState (), false, it->GetNumSentBytes ());
				s << "</div>\r\n";
			}
			s << "</div>\r\n<br>\r\n";
		}
		s << "<br>\r\n";

		s << "<b>" << tr("Tags") << "</b><br>\r\n"
		  << tr("Incoming") << ": <i>" << dest->GetNumIncomingTags () << "</i><br>\r\n";
		auto sessionsList = dest->GetSessionsList ();
		if (!sessionsList.empty ()) {
			std::stringstream tmp_s; uint32_t out_tags = 0;
			for (const auto& it: sessionsList) {
				tmp_s << "<tr><td>" << i2p::client::context.GetAddressBook ().ToAddress(it.first) << "</td><td>" << it.second->GetNumOutgoingTags () << "</td></tr>\r\n";
				out_tags += it.second->GetNumOutgoingTags ();
			}
			s << "<div class='slide'><label for='slide-tags'>" << tr("Outgoing") << ": <i>" << out_tags << "</i></label>\r\n"
			  << "<input type=\"checkbox\" id=\"slide-tags\" />\r\n"
			  << "<div class=\"slidecontent\">\r\n"
			  << "<table>\r\n<thead><tr><th>" << tr("Destination") << "</th><th>" << tr("Amount") << "</th></tr></thead>\r\n"
			  << "<tbody class=\"tableitem\">\r\n" << tmp_s.str () << "</tbody>\r\n</table>\r\n"
			  << "</div>\r\n</div>\r\n";
		} else
			s << tr("Outgoing") << ": <i>0</i><br>\r\n";
		s << "<br>\r\n";

		auto numECIESx25519Tags = dest->GetNumIncomingECIESx25519Tags ();
		if (numECIESx25519Tags > 0) {
			s << "<b>ECIESx25519</b><br>\r\n" << tr("Incoming Tags") << ": <i>" << numECIESx25519Tags << "</i><br>\r\n";
			auto eciesSessions = dest->GetECIESx25519SessionsList ();
			bool eciesReady = eciesSessions.wait_for (std::chrono::seconds (HTTP_PAGE_WAIT_TIMEOUT)) == std::future_status::ready;
			if (!eciesReady)
				s << tr("Sessions are not available") << "<br>\r\n";
			auto eciesSessionsList = eciesReady ? eciesSessions.get () :
				std::vector<i2p::garlic::ECIESX25519AEADRatchetSessionPtr> ();
			if (!eciesSessionsList.empty ())
			{
				std::stringstream tmp_s; uint32_t ecies_sessions = 0;
				for (const auto& it: eciesSessionsList) {
					tmp_s << "<tr><td>" << i2p::client::context.GetAddressBook ().ToAddress(it->GetDestination ()) << "</td><td>" << it->GetState () << "</td></tr>\r\n";
					ecies_sessions++;
				}
				s << "<div class='slide'><label for='slide-ecies-sessions'>" << tr("Tags sessions") << ": <i>" << ecies_sessions << "</i></label>\r\n"
				  << "<input type=\"checkbox\" id=\"slide-ecies-sessions\" />\r\n"
				  << "<div class=\"slidecontent\">\r\n"
				  << "<table>\r\n<thead><tr><th>" << tr("Destination") << "</th><th>" << tr("Status") << "</th></tr></thead>\r\n"
				  << "<tbody class=\"tableitem\">\r\n" << tmp_s.str () << "</tbody>\r\n</table>\r\n"
				  << "</div>\r\n</div>\r\n";
			} else
				s << tr("Tags sessions") << ": <i>0</i><br>\r\n";
			s << "<br>\r\n";
		}
	}

	void ShowLocalDestination (std::stringstream& s, const std::string& b32, uint32_t token)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		s << "<b>" << tr("Local Destination") << ":</b><br>\r\n<br>\r\n";
		i2p::data::IdentHash ident;
		ident.FromBase32 (b32);
		auto dest = i2p::client::context.FindLocalDestination (ident);

		if (dest)
		{
			ShowLeaseSetDestination (s, dest, token);

			// Print table with streams information
			s << "<table>\r\n<caption>" << tr("Streams") << "</caption>\r\n"
			  << "<thead><tr>"
			  << "<th class=\"col-id\">StreamID</th>"
			  << "<th class=\"col-btn\">&nbsp;</th>" // Stream closing button column
			  << "<th class=\"streamdest\">Destination</th>"
			  << "<th>Sent</th>"
			  << "<th>Received</th>"
			  << "<th>Out</th>"
			  << "<th>In</th>"
			  << "<th>Buf</th>"
			  << "<th>RTT</th>"
			  << "<th>Window</th>"
			  << "<th>Status</th>"
			  << "</tr></thead>\r\n"
			  << "<tbody class=\"tableitem\">\r\n";

			auto safeB32 = HtmlEscape (b32);
			for (const auto& it: dest->GetAllStreams ())
			{
				auto remoteIdent = it->GetRemoteIdentity ();
				std::string streamDest = remoteIdent ? i2p::client::context.GetAddressBook ().ToAddress (remoteIdent) : "unknown";
				std::string streamDestShort = (streamDest.length () > 12) ? (streamDest.substr (0, 12) + "&hellip;.b32.i2p") : streamDest;
				s << "<tr>";
				s << "<td>" << it->GetRecvStreamID () << "</td>";
				if (it->GetRecvStreamID ()) {
					s << "<td><form class=\"inline-form\" method=\"post\" action=\"" << webroot << "\">"
					  << "<input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_KILLSTREAM << "\">"
					  << "<input type=\"hidden\" name=\"b32\" value=\"" << safeB32 << "\">"
					  << "<input type=\"hidden\" name=\"streamID\" value=\"" << it->GetRecvStreamID () << "\">"
					  << "<input type=\"hidden\" name=\"token\" value=\"" << token << "\">"
					  << "<button type=\"submit\" class=\"icon-btn\" title=\"" << tr("Close stream") << "\" aria-label=\"" << tr("Close stream") << "\">&#10008;</button></form></td>";
				}
				else {
					s << "<td> !! FIXME !! </td>"; // TODO: FIXME: Undefined HTML code
				}
				s << "<td class=\"streamdest\" title=\"" << streamDest << "\">" << streamDestShort << "</td>";
				s << "<td>" << it->GetNumSentBytes () << "</td>";
				s << "<td>" << it->GetNumReceivedBytes () << "</td>";
				s << "<td>" << it->GetSendQueueSize () << "</td>";
				s << "<td>" << it->GetReceiveQueueSize () << "</td>";
				s << "<td>" << it->GetSendBufferSize () << "</td>";
				s << "<td>" << it->GetRTT () << "</td>";
				s << "<td>" << it->GetWindowSize () << "</td>";
				s << "<td>" << (int)it->GetStatus () << "</td>";
				s << "</tr>\r\n";
			}
			s << "</tbody>\r\n</table>\r\n<br>\r\n";
		}
		else
			ShowError(s, tr("Such destination is not found"));
	}

	void ShowI2CPLocalDestination (std::stringstream& s, const std::string& id)
	{
		auto i2cpServer = i2p::client::context.GetI2CPServer ();
		if (i2cpServer)
		{
			s << "<b>I2CP " << tr("Local Destination") << ":</b><br>\r\n<br>\r\n";
			std::shared_ptr<i2p::client::I2CPSession> session;
			try { session = i2cpServer->FindSessionByID ((uint16_t)std::stoi (id)); }
			catch (std::exception&) {}
			if (session)
				ShowLeaseSetDestination (s, session->GetDestination (), 0);
			else
				ShowError(s, tr("I2CP session not found"));
		}
		else
			ShowError(s, tr("I2CP is not enabled"));
	}

	void ShowLeasesSets(std::stringstream& s)
	{
		if (i2p::data::netdb.GetNumLeaseSets ())
		{
			s << "<b>" << tr("LeaseSets") << ":</b><br>\r\n<div class=\"list\">\r\n";
			int counter = 1;
			// for each lease set
			i2p::data::netdb.VisitLeaseSets(
				[&s, &counter](const i2p::data::IdentHash dest, std::shared_ptr<i2p::data::LeaseSet> leaseSet)
				{
					// create copy of lease set so we extract leases
					auto storeType = leaseSet->GetStoreType ();
					std::unique_ptr<i2p::data::LeaseSet> ls;
					if (storeType == i2p::data::NETDB_STORE_TYPE_LEASESET)
						ls.reset (new i2p::data::LeaseSet (leaseSet->GetBuffer(), leaseSet->GetBufferLen()));
					else
					{
						ls.reset (new i2p::data::LeaseSet2 (storeType));
						// copy to buffer with leading store type
						std::vector<uint8_t> buf(leaseSet->GetBufferLen() + 1);
						buf[0] = storeType;
						memcpy (buf.data () + 1, leaseSet->GetBuffer(), leaseSet->GetBufferLen());
						ls->Update (buf.data () + 1, buf.size () - 1, nullptr, false);
					}
					if (!ls) return;
					s << "<div class=\"leaseset listitem";
					if (ls->IsExpired())
						s << " expired"; // additional css class for expired
					s << "\">\r\n";
					if (!ls->IsValid())
						s << "<div class=\"invalid\">!! " << tr("Invalid") << " !! </div>\r\n";
					s << "<div class=\"slide\"><label for=\"slide" << counter << "\">" << dest.ToBase32() << "</label>\r\n";
					s << "<input type=\"checkbox\" id=\"slide" << (counter++) << "\" />\r\n";
					s << "<div class=\"slidecontent\">\r\n";
					s << "<b>" << tr("Store type") << ":</b> " << (int)storeType << "<br>\r\n";
					s << "<b>" << tr("Expires") << ":</b> " << ConvertTime(ls->GetExpirationTime()) << "<br>\r\n";
					if (storeType == i2p::data::NETDB_STORE_TYPE_LEASESET || storeType == i2p::data::NETDB_STORE_TYPE_STANDARD_LEASESET2)
					{
						// leases information is available
						auto leases = ls->GetNonExpiredLeases();
						s << "<b>" << tr("Non Expired Leases") << ": " << leases.size() << "</b><br>\r\n";
						for ( auto & l : leases )
						{
							s << "<b>" << tr("Gateway") << ":</b> " << l->tunnelGateway.ToBase64() << "<br>\r\n";
							s << "<b>" << tr("TunnelID") << ":</b> " << l->tunnelID << "<br>\r\n";
							s << "<b>" << tr("EndDate") << ":</b> " << ConvertTime(l->endDate) << "<br>\r\n";
						}
					}
					s << "</div>\r\n</div>\r\n"; // class slide class slidecontent
					s << "</div>\r\n"; // class leaseset listitem
				}
			);
			// end for each lease set
			s << "</div>\r\n<br>\r\n";
		}
		else if (!i2p::context.IsFloodfill ())
		{
			s << "<b>" << tr("LeaseSets") << ":</b> " << tr(/* Message on LeaseSets page */ "floodfill mode is disabled") << ".<br>\r\n";
		}
		else
		{
			s << "<b>" << tr("LeaseSets") << ":</b> 0<br>\r\n";
		}
	}

	void ShowTunnels (std::stringstream& s)
	{
		s << "<b>" << tr("Tunnels") << ":</b><br>\r\n";
		s << "<b>" << tr("Queue size") << ":</b> " << i2p::tunnel::tunnels.GetQueueSize () << "<br>\r\n<br>\r\n";
		s << "<b>" << tr("TBM Queue size") << ":</b> " << i2p::tunnel::tunnels.GetTBMQueueSize () << "<br>\r\n<br>\r\n";

		auto ExplPool = i2p::tunnel::tunnels.GetExploratoryPool ();

		s << "<b>" << tr("Inbound tunnels") << ":</b><br>\r\n<div class=\"list\">\r\n";
		for (auto & it : i2p::tunnel::tunnels.GetInboundTunnelsList ()) {
			s << "<div class=\"listitem\">";
			if (it->GetNumHops ())
			{
				it->VisitTunnelHops(
					[&s](std::shared_ptr<const i2p::data::IdentityEx> hopIdent)
					{
						s << "&#8658; ";
						ShowHop(s, *hopIdent);
						s << " ";
					}
				);
			}
			s << "&#8658; " << it->GetTunnelID () << ":me";
			if (it->LatencyIsKnown())
			s << " ( " << tr("%dms", it->GetMeanLatency()) << " )";
			ShowTunnelDetails(s, it->GetState (), (it->GetTunnelPool () == ExplPool), it->GetNumReceivedBytes ());
			s << "</div>\r\n";
		}
		s << "</div>\r\n<br>\r\n";
		s << "<b>" << tr("Outbound tunnels") << ":</b><br>\r\n<div class=\"list\">\r\n";
		for (auto & it : i2p::tunnel::tunnels.GetOutboundTunnelsList ()) {
			s << "<div class=\"listitem\">";
			s << it->GetTunnelID () << ":me &#8658;";
			// for each tunnel hop if not zero-hop
			if (it->GetNumHops ())
			{
				it->VisitTunnelHops(
					[&s](std::shared_ptr<const i2p::data::IdentityEx> hopIdent)
					{
						s << " ";
						ShowHop(s, *hopIdent);
						s << " &#8658;";
					}
				);
			}
			if (it->LatencyIsKnown())
			s << " ( " << tr("%dms", it->GetMeanLatency()) << " )";
			ShowTunnelDetails(s, it->GetState (), (it->GetTunnelPool () == ExplPool), it->GetNumSentBytes ());
			s << "</div>\r\n";
		}
		s << "</div>\r\n<br>\r\n";
	}

	static void ShowCommands (std::stringstream& s, uint32_t token)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		std::string theme; i2p::config::GetOption("http.theme", theme);
		bool showTotalTCSR = false; i2p::config::GetOption("http.showTotalTCSR", showTotalTCSR);
		std::string currLang = i2p::client::context.GetLanguage ()->GetLanguage();
		uint64_t bwLimit = i2p::context.GetBandwidthLimit ();
		int shareRatio = i2p::context.GetShareRatio ();
		uint32_t maxTunnels = i2p::tunnel::tunnels.GetMaxNumTransitTunnels ();
		bool acceptsTransit = i2p::context.AcceptsTunnels ();
		bool isFloodfill = i2p::context.IsFloodfill ();
		std::string logLevel = LogLevelToString (i2p::log::Logger ().GetLogLevel ());
		int refreshSec = g_RefreshInterval.load ();
		bool hasOverrides = HasWebconsoleOverrides ();

		// 1. Live & Persistent Settings card
		s << "<section class=\"card\">\r\n"
		  << "  <div class=\"card-title\"><span>Router &amp; Web Console Settings</span>"
		  << (hasOverrides ? "<span class=\"pill pill-info\">Saved overrides active (webconsole.conf)</span>" : "<span class=\"pill pill-muted\">Using i2pd.conf defaults</span>")
		  << "</div>\r\n"
		  << "  <form method=\"post\" action=\"" << webroot << "\">\r\n"
		  << "    <input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_SAVE_SETTINGS << "\">\r\n"
		  << "    <input type=\"hidden\" name=\"token\" value=\"" << token << "\">\r\n"
		  << "    <div class=\"form-grid\">\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-bw\">Bandwidth limit (KiB/s)</label>\r\n"
		  << "        <input id=\"set-bw\" type=\"number\" name=\"bandwidth\" min=\"12\" max=\"1000000\" value=\"" << bwLimit << "\">\r\n"
		  << "        <div class=\"actions-row mt-4\">\r\n"
		  << "          <button type=\"button\" class=\"btn btn-sm\" data-set-target=\"set-bw\" data-set-value=\"48\">L (48)</button>\r\n"
		  << "          <button type=\"button\" class=\"btn btn-sm\" data-set-target=\"set-bw\" data-set-value=\"256\">O (256)</button>\r\n"
		  << "          <button type=\"button\" class=\"btn btn-sm\" data-set-target=\"set-bw\" data-set-value=\"2048\">P (2048)</button>\r\n"
		  << "          <button type=\"button\" class=\"btn btn-sm\" data-set-target=\"set-bw\" data-set-value=\"1000000\">X (Unlim)</button>\r\n"
		  << "        </div>\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-share\">Transit share ratio (0&ndash;100%)</label>\r\n"
		  << "        <input id=\"set-share\" type=\"number\" name=\"share\" min=\"0\" max=\"100\" value=\"" << shareRatio << "\">\r\n"
		  << "        <span class=\"field-hint\">Current transit cap: " << i2p::context.GetTransitBandwidthLimit () << " KiB/s</span>\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-transit\">Transit tunnels</label>\r\n"
		  << "        <select id=\"set-transit\" name=\"accept_transit\">\r\n"
		  << "          <option value=\"1\"" << (acceptsTransit ? " selected" : "") << ">Accept transit tunnels</option>\r\n"
		  << "          <option value=\"0\"" << (!acceptsTransit ? " selected" : "") << ">Decline transit tunnels</option>\r\n"
		  << "        </select>\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-limit\">" << tr("Transit tunnels limit") << "</label>\r\n"
		  << "        <input id=\"set-limit\" type=\"number\" name=\"limit\" min=\"2\" max=\"" << TRANSIT_TUNNELS_LIMIT << "\" value=\"" << maxTunnels << "\">\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-ff\">Floodfill mode</label>\r\n"
		  << "        <select id=\"set-ff\" name=\"floodfill\">\r\n"
		  << "          <option value=\"0\"" << (!isFloodfill ? " selected" : "") << ">Disabled (Standard router)</option>\r\n"
		  << "          <option value=\"1\"" << (isFloodfill ? " selected" : "") << ">Enabled (Floodfill)</option>\r\n"
		  << "        </select>\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-log\">" << tr("Logging level") << "</label>\r\n"
		  << "        <select id=\"set-log\" name=\"loglevel\">\r\n";
		for (const char* lvl : { "none", "critical", "error", "warn", "info", "debug" })
			s << "          <option value=\"" << lvl << "\"" << (logLevel == lvl ? " selected" : "") << ">" << lvl << "</option>\r\n";
		s << "        </select>\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-theme\">Web console theme</label>\r\n"
		  << "        <select id=\"set-theme\" name=\"theme\">\r\n";
		for (const std::pair<const char*, const char*>& th : std::vector<std::pair<const char*, const char*>>{
				{"system", "System (Auto)"}, {"dark", "Dark"}, {"light", "Light"}, {"black", "Classic Black"}, {"white", "Classic White"}})
			s << "          <option value=\"" << th.first << "\"" << (theme == th.first ? " selected" : "") << ">" << th.second << "</option>\r\n";
		s << "        </select>\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-refresh\">Dashboard auto-refresh</label>\r\n"
		  << "        <select id=\"set-refresh\" name=\"refresh\">\r\n"
		  << "          <option value=\"0\"" << (refreshSec == 0 ? " selected" : "") << ">Off (manual)</option>\r\n"
		  << "          <option value=\"5\"" << (refreshSec == 5 ? " selected" : "") << ">Every 5 seconds</option>\r\n"
		  << "          <option value=\"10\"" << (refreshSec == 10 ? " selected" : "") << ">Every 10 seconds</option>\r\n"
		  << "          <option value=\"30\"" << (refreshSec == 30 ? " selected" : "") << ">Every 30 seconds</option>\r\n"
		  << "        </select>\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-lang\">" << tr("Change language") << "</label>\r\n"
		  << "        <select id=\"set-lang\" name=\"lang\">\r\n";
		for (const auto& it: i2p::i18n::languages)
			s << "          <option value=\"" << it.first << "\"" << ((it.first == currLang) ? " selected" : "") << ">" << it.second.LocaleName << "</option>\r\n";
		s << "        </select>\r\n"
		  << "      </div>\r\n"
		  << "      <div class=\"field\">\r\n"
		  << "        <label for=\"set-tot-tcsr\">Total TCSR since start</label>\r\n"
		  << "        <select id=\"set-tot-tcsr\" name=\"show_total_tcsr\">\r\n"
		  << "          <option value=\"0\"" << (!showTotalTCSR ? " selected" : "") << ">Hidden</option>\r\n"
		  << "          <option value=\"1\"" << (showTotalTCSR ? " selected" : "") << ">Shown on dashboard</option>\r\n"
		  << "        </select>\r\n"
		  << "      </div>\r\n"
		  << "    </div>\r\n"
		  << "    <div class=\"actions-row actions-sep\">\r\n"
		  << "      <label class=\"check-label\">\r\n"
		  << "        <input type=\"checkbox\" name=\"persist\" value=\"1\" checked> Save across restarts (<code>" << HtmlEscape (GetWebconsoleOverridesPath ().filename ().string ()) << "</code> in datadir)\r\n"
		  << "      </label>\r\n"
		  << "      <button type=\"submit\" class=\"btn btn-primary\">Apply Settings</button>\r\n"
		  << "    </div>\r\n"
		  << "  </form>\r\n";
		if (hasOverrides)
		{
			s << "  <form method=\"post\" action=\"" << webroot << "\" class=\"mt-10\" data-confirm=\"Remove saved webconsole.conf overrides? Next restart will use i2pd.conf defaults.\">\r\n"
			  << "    <input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_RESET_SETTINGS << "\">\r\n"
			  << "    <input type=\"hidden\" name=\"token\" value=\"" << token << "\">\r\n"
			  << "    <button type=\"submit\" class=\"btn btn-sm\">Reset saved overrides</button>\r\n"
			  << "  </form>\r\n";
		}
		s << "</section>\r\n";

		// 2. Router Actions card (all POST + CSRF token)
		auto postBtn = [&](const char* cmd, std::string_view label, const char* cls, const char* confirmMsg) {
			s << "    <form class=\"inline-form\" method=\"post\" action=\"" << webroot << "\"";
			if (confirmMsg) s << " data-confirm=\"" << HtmlEscape (confirmMsg) << "\"";
			s << ">\r\n"
			  << "      <input type=\"hidden\" name=\"cmd\" value=\"" << cmd << "\">\r\n"
			  << "      <input type=\"hidden\" name=\"token\" value=\"" << token << "\">\r\n"
			  << "      <button type=\"submit\" class=\"btn " << cls << "\">" << label << "</button>\r\n"
			  << "    </form>\r\n";
		};

		s << "<section class=\"card\">\r\n"
		  << "  <div class=\"card-title\"><span>" << tr("Router commands") << "</span></div>\r\n"
		  << "  <div class=\"actions-row\">\r\n";
		postBtn (HTTP_COMMAND_RUN_PEER_TEST, tr("Run peer test"), "", nullptr);
		postBtn (HTTP_COMMAND_RESEED, "Trigger NetDB reseed", "", "Trigger a NetDB reseed now?");
		postBtn (HTTP_COMMAND_RELOAD_TUNNELS_CONFIG, tr("Reload tunnels configuration"), "", nullptr);
		postBtn (HTTP_COMMAND_RELOAD_CSS, tr("Reload external CSS styles"), "", nullptr);
#if ((!defined(WIN32) && !defined(QT_GUI_LIB) && !defined(ANDROID)) || defined(ANDROID_BINARY))
		if (Daemon.gracefulShutdownInterval)
			postBtn (HTTP_COMMAND_SHUTDOWN_CANCEL, tr("Cancel graceful shutdown"), "btn-primary", nullptr);
		else
			postBtn (HTTP_COMMAND_SHUTDOWN_START, tr("Start graceful shutdown"), "btn-danger", "Start graceful shutdown (10 min)?");
#elif defined(WIN32_APP)
		if (i2p::util::DaemonWin32::Instance().isGraceful)
			postBtn (HTTP_COMMAND_SHUTDOWN_CANCEL, tr("Cancel graceful shutdown"), "btn-primary", nullptr);
		else
			postBtn (HTTP_COMMAND_SHUTDOWN_START, tr("Start graceful shutdown"), "btn-danger", "Start graceful shutdown?");
#endif
		postBtn (HTTP_COMMAND_SHUTDOWN_NOW, tr("Force shutdown"), "btn-danger", "Force immediate i2pd shutdown? Active connections will drop.");
		s << "  </div>\r\n"
		  << "  <div class=\"field-hint mt-10\">Saved settings are written to <code>" << HtmlEscape (GetWebconsoleOverridesPath ().string ())
		  << "</code>, keeping <code>/etc/i2pd/i2pd.conf</code> read-only for systemd hardening.</div>\r\n"
		  << "</section>\r\n";
	}

	static void ShowLogs (std::stringstream& s, uint32_t token, const std::string& filterLevel)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		LogLevel maxLvl = eLogDebug;
		if (filterLevel == "error") maxLvl = eLogError;
		else if (filterLevel == "warn") maxLvl = eLogWarning;
		else if (filterLevel == "info") maxLvl = eLogInfo;

		auto entries = i2p::log::Logger ().GetRecentLogs (maxLvl, 200);
		s << "<section class=\"card\">\r\n"
		  << "  <div class=\"card-title\"><span>Recent Router Logs (" << entries.size () << ")</span>"
		  << "<span class=\"pill pill-muted\">Current level: " << LogLevelToString (i2p::log::Logger ().GetLogLevel ()) << "</span></div>\r\n"
		  << "  <div class=\"actions-row mb-12\">\r\n"
		  << "    <a class=\"btn btn-sm" << (filterLevel.empty () || filterLevel == "all" ? " selected" : "") << "\" href=\"" << webroot << "?page=" << HTTP_PAGE_LOGS << "\">All</a>\r\n"
		  << "    <a class=\"btn btn-sm" << (filterLevel == "error" ? " selected" : "") << "\" href=\"" << webroot << "?page=" << HTTP_PAGE_LOGS << "&level=error\">Error+</a>\r\n"
		  << "    <a class=\"btn btn-sm" << (filterLevel == "warn" ? " selected" : "") << "\" href=\"" << webroot << "?page=" << HTTP_PAGE_LOGS << "&level=warn\">Warn+</a>\r\n"
		  << "    <a class=\"btn btn-sm" << (filterLevel == "info" ? " selected" : "") << "\" href=\"" << webroot << "?page=" << HTTP_PAGE_LOGS << "&level=info\">Info+</a>\r\n"
		  << "    <input id=\"log-search\" type=\"search\" class=\"grow-input\" placeholder=\"Filter text...\" aria-label=\"Filter log lines\">\r\n"
		  << "    <form class=\"inline-form\" method=\"post\" action=\"" << webroot << "\">\r\n"
		  << "      <input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_CLEAR_LOGS << "\">\r\n"
		  << "      <input type=\"hidden\" name=\"token\" value=\"" << token << "\">\r\n"
		  << "      <button type=\"submit\" class=\"btn btn-sm\">Clear buffer</button>\r\n"
		  << "    </form>\r\n"
		  << "  </div>\r\n"
		  << "  <div id=\"log-box\" class=\"log-box\">\r\n";
		if (entries.empty ())
		{
			s << "    <div class=\"empty-note\">No log entries captured yet for this filter.</div>\r\n";
		}
		else
		{
			for (auto it = entries.rbegin (); it != entries.rend (); ++it)
			{
				struct tm caltime;
#ifdef _WIN32
				localtime_s (&caltime, &it->timestamp);
#else
				localtime_r (&it->timestamp, &caltime);
#endif
				char tbuf[16];
				snprintf (tbuf, sizeof (tbuf), "%02d:%02d:%02d", caltime.tm_hour, caltime.tm_min, caltime.tm_sec);
				std::string lvl = LogLevelToString (it->level);
				s << "    <div class=\"log-row\"><span class=\"log-ts\">" << tbuf << "</span>"
				  << "<span class=\"log-lvl log-lvl-" << lvl << "\">" << lvl << "</span>"
				  << "<span class=\"log-msg\">" << HtmlEscape (it->text) << "</span></div>\r\n";
			}
		}
		s << "  </div>\r\n"
		  << "</section>\r\n";
	}

	static std::string UrlEncodeComponent (std::string_view str)
	{
		static const char hex[] = "0123456789ABCDEF";
		std::string out;
		out.reserve (str.length () * 3);
		for (unsigned char ch: str)
		{
			if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
				ch == '-' || ch == '.' || ch == '_' || ch == '~')
				out += (char)ch;
			else
			{
				out += '%';
				out += hex[ch >> 4];
				out += hex[ch & 0x0F];
			}
		}
		return out;
	}

	static std::string FormatLocalTime (uint64_t ts)
	{
		if (!ts) return "";
		time_t t = (time_t)ts;
		struct tm caltime;
#ifdef _WIN32
		if (localtime_s (&caltime, &t)) return "";
#else
		if (!localtime_r (&t, &caltime)) return "";
#endif
		char buf[64];
		snprintf (buf, sizeof (buf), "%04d-%02d-%02d %02d:%02d", caltime.tm_year + 1900, caltime.tm_mon + 1,
			caltime.tm_mday, caltime.tm_hour, caltime.tm_min);
		return buf;
	}

	// only plain host names are turned into links, anything else from a subscription is shown as text
	static bool IsLinkableHostName (std::string_view name)
	{
		if (name.length () <= 4 || name.length () > 255 || !name.ends_with (".i2p")) return false;
		if (name.front () == '.' || name.front () == '-' || name.find ("..") != std::string_view::npos) return false;
		for (char ch: name)
			if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-'))
				return false;
		return true;
	}

	static char AddressBookLetter (std::string_view name)
	{
		if (name.empty ()) return '#';
		char ch = name[0];
		if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
		return (ch >= 'a' && ch <= 'z') ? ch : '#';
	}

	static void ShowAddressBookSubscriptions (std::stringstream& s, uint32_t token)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		auto& book = i2p::client::context.GetAddressBook ();
		auto subscriptions = book.GetSubscriptions ();
		bool downloading = book.IsDownloading ();
		s << "<section class=\"card\">\r\n"
		  << "  <div class=\"card-title\"><span>Subscriptions (" << subscriptions.size () << ")</span>";
		if (downloading)
			s << "<span class=\"pill pill-info\">Download running</span>";
		s << "</div>\r\n"
		  << "  <p class=\"field-hint\">A subscription is a hosts.txt file on an I2P site. New hosts are added, existing names are kept. "
		  << "Subscriptions are checked every 12 hours, one at a time. Entries from the config file are read-only here.</p>\r\n";
		if (subscriptions.empty ())
			s << "  <div class=\"empty-note\">No subscriptions configured.</div>\r\n";
		else
		{
			s << "  <table>\r\n<thead><tr><th>URL</th><th>Source</th><th>Last check</th><th>Result</th><th>New hosts</th><th></th></tr></thead>\r\n<tbody>\r\n";
			for (const auto& it: subscriptions)
			{
				const char * pill = "pill-muted", * status = "never";
				switch (it.lastStatus)
				{
					case i2p::client::AddressBookSubscriptionInfo::eOK: pill = "pill-ok"; status = "updated"; break;
					case i2p::client::AddressBookSubscriptionInfo::eNotModified: pill = "pill-muted"; status = "not modified"; break;
					case i2p::client::AddressBookSubscriptionInfo::eFailed: pill = "pill-err"; status = "failed"; break;
					default: ;
				}
				s << "<tr><td class=\"tableitem\">" << HtmlEscape (it.url) << "</td>"
				  << "<td>" << (it.fromConsole ? "console" : "config") << "</td>"
				  << "<td class=\"tableitem\">" << (it.lastCheck ? FormatLocalTime (it.lastCheck) : "&#8212;") << "</td>"
				  << "<td><span class=\"pill " << pill << "\">" << status << "</span></td>"
				  << "<td class=\"tableitem\">" << (it.lastStatus == i2p::client::AddressBookSubscriptionInfo::eOK ? std::to_string (it.lastNewHosts) : "") << "</td>"
				  << "<td><div class=\"actions-row\">"
				  << "<form class=\"inline-form\" method=\"post\" action=\"" << webroot << "\">"
				  << "<input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_ADDRESSBOOK_FETCH_SUBSCRIPTION << "\">"
				  << "<input type=\"hidden\" name=\"url\" value=\"" << HtmlEscape (it.url) << "\">"
				  << "<input type=\"hidden\" name=\"token\" value=\"" << token << "\">"
				  << "<button type=\"submit\" class=\"btn btn-sm\"" << (downloading ? " disabled" : "") << ">Fetch now</button></form>";
				if (it.fromConsole)
					s << "<form class=\"inline-form\" method=\"post\" action=\"" << webroot << "\">"
					  << "<input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_ADDRESSBOOK_REMOVE_SUBSCRIPTION << "\">"
					  << "<input type=\"hidden\" name=\"url\" value=\"" << HtmlEscape (it.url) << "\">"
					  << "<input type=\"hidden\" name=\"token\" value=\"" << token << "\">"
					  << "<button type=\"submit\" class=\"btn btn-sm\">Remove</button></form>";
				s << "</div></td></tr>\r\n";
			}
			s << "</tbody>\r\n  </table>\r\n";
		}
		s << "  <form class=\"actions-row mt-12\" method=\"post\" action=\"" << webroot << "\">\r\n"
		  << "    <input type=\"hidden\" name=\"cmd\" value=\"" << HTTP_COMMAND_ADDRESSBOOK_ADD_SUBSCRIPTION << "\">\r\n"
		  << "    <input type=\"hidden\" name=\"token\" value=\"" << token << "\">\r\n"
		  << "    <input type=\"url\" name=\"url\" class=\"grow-input\" required maxlength=\"" << i2p::client::MAX_SUBSCRIPTION_URL_LENGTH
		  << "\" placeholder=\"http://example.i2p/hosts.txt\" aria-label=\"Subscription URL\">\r\n"
		  << "    <button type=\"submit\" class=\"btn btn-sm btn-primary\">Add subscription</button>\r\n"
		  << "  </form>\r\n"
		  << "  <p class=\"field-hint\">Only http:// URLs of .i2p sites. Added subscriptions are stored in addressbook/console-subscriptions.txt. "
		  << "Download results are written to the <a href=\"" << webroot << "?page=" << HTTP_PAGE_LOGS << "\">log</a>.</p>\r\n"
		  << "</section>\r\n";
	}

	static void ShowAddressBook (std::stringstream& s, std::map<std::string, std::string>& params, uint32_t token)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		auto& book = i2p::client::context.GetAddressBook ();
		if (!book.IsEnabled ())
		{
			s << "<section class=\"card\"><div class=\"card-title\"><span>Address book</span></div>"
			  << "<div class=\"empty-note\">The address book is disabled (addressbook.enabled = false).</div></section>\r\n";
			return;
		}

		auto decodeParam = [&params](const char * name)
		{
			auto it = params.find (name);
			if (it == params.end ()) return std::string ();
			std::string tmp = it->second;
			for (char& ch: tmp) if (ch == '+') ch = ' ';
			return i2p::http::UrlDecode (tmp);
		};
		std::string view = decodeParam ("view");
		if (view != "new" && view != "subs") view = "all";
		std::string query = decodeParam ("q");
		if (query.length () > ADDRESSBOOK_MAX_QUERY_LENGTH) query.resize (ADDRESSBOOK_MAX_QUERY_LENGTH);
		boost::algorithm::trim (query);
		std::string queryLower = boost::algorithm::to_lower_copy (query);
		std::string letter = decodeParam ("letter");
		if (letter.length () != 1 || !((letter[0] >= 'a' && letter[0] <= 'z') || letter[0] == '#')) letter.clear ();
		size_t pageNum = 1;
		auto pageParam = decodeParam ("p");
		if (!pageParam.empty () && pageParam.length () <= 9 && pageParam.find_first_not_of ("0123456789") == std::string::npos)
			pageNum = std::stoul (pageParam);
		if (!pageNum) pageNum = 1;
		// a pasted b32 address matches the destination column
		std::string queryB32 = queryLower;
		if (queryB32.starts_with ("http://")) queryB32 = queryB32.substr (7);
		while (!queryB32.empty () && queryB32.back () == '/') queryB32.pop_back ();
		if (queryB32.ends_with (".b32.i2p")) queryB32.resize (queryB32.length () - 8);
		if (queryB32.length () < 4 || queryB32.find_first_not_of ("abcdefghijklmnopqrstuvwxyz234567") != std::string::npos)
			queryB32.clear (); // can't be part of a base32 address

		auto pageLink = [&](std::string_view v, std::string_view l, std::string_view q, size_t p)
		{
			std::string link = webroot + "?page=" + HTTP_PAGE_ADDRESSBOOK + "&amp;view=" + std::string (v);
			if (!l.empty ()) link += "&amp;letter=" + UrlEncodeComponent (l);
			if (!q.empty ()) link += "&amp;q=" + UrlEncodeComponent (q);
			if (p > 1) link += "&amp;p=" + std::to_string (p);
			return link;
		};

		std::vector<i2p::client::AddressBookEntry> entries;
		if (view != "subs") entries = book.GetEntries ();
		size_t numNew = 0;
		std::array<size_t, 27> letterCounts {}; // '#', a-z
		auto letterIndex = [](char ch) { return ch == '#' ? 0 : ch - 'a' + 1; };
		for (const auto& it: entries)
		{
			letterCounts[letterIndex (AddressBookLetter (it.name))]++;
			if (it.added) numNew++;
		}

		// tabs and search
		s << "<section class=\"card\">\r\n"
		  << "  <div class=\"card-title\"><span>Address book</span>";
		if (view != "subs") s << "<span class=\"pill pill-muted\">" << entries.size () << " hosts</span>";
		s << "</div>\r\n"
		  << "  <div class=\"actions-row mb-12\">\r\n"
		  << "    <a class=\"btn btn-sm" << (view == "all" ? " selected" : "") << "\" href=\"" << pageLink ("all", "", "", 1) << "\">All (A&#8211;Z)</a>\r\n"
		  << "    <a class=\"btn btn-sm" << (view == "new" ? " selected" : "") << "\" href=\"" << pageLink ("new", "", "", 1) << "\">Newest" << (view != "subs" ? " (" + std::to_string (numNew) + ")" : std::string ()) << "</a>\r\n"
		  << "    <a class=\"btn btn-sm" << (view == "subs" ? " selected" : "") << "\" href=\"" << pageLink ("subs", "", "", 1) << "\">Subscriptions</a>\r\n";
		if (view != "subs")
			s << "    <form class=\"search-form\" method=\"get\" action=\"" << webroot << "\" role=\"search\">"
			  << "<input type=\"hidden\" name=\"page\" value=\"" << HTTP_PAGE_ADDRESSBOOK << "\">"
			  << "<input type=\"hidden\" name=\"view\" value=\"" << view << "\">"
			  << "<input type=\"search\" name=\"q\" class=\"grow-input\" value=\"" << HtmlEscape (query) << "\" maxlength=\"" << ADDRESSBOOK_MAX_QUERY_LENGTH
			  << "\" placeholder=\"Search name or b32 address...\" aria-label=\"Search the address book\">"
			  << "<button type=\"submit\" class=\"btn btn-sm\">Search</button></form>\r\n";
		s << "  </div>\r\n";

		if (view == "subs")
		{
			s << "</section>\r\n";
			ShowAddressBookSubscriptions (s, token);
			return;
		}

		if (view == "all")
		{
			// letter index, numbers and other characters are grouped under #
			s << "  <div class=\"actions-row mb-12\" aria-label=\"Index\">\r\n"
			  << "    <a class=\"btn btn-sm" << (letter.empty () ? " selected" : "") << "\" href=\"" << pageLink ("all", "", query, 1) << "\">All</a>\r\n";
			std::string letters = "#abcdefghijklmnopqrstuvwxyz";
			for (char ch: letters)
			{
				std::string l (1, ch);
				auto count = letterCounts[letterIndex (ch)];
				if (count)
					s << "    <a class=\"btn btn-sm" << (letter == l ? " selected" : "") << "\" href=\"" << pageLink ("all", l, query, 1)
					  << "\" title=\"" << count << " hosts\">" << (char)(ch == '#' ? '#' : ch - 'a' + 'A') << "</a>\r\n";
				else
					s << "    <span class=\"btn btn-sm\" aria-disabled=\"true\">" << (char)(ch == '#' ? '#' : ch - 'a' + 'A') << "</span>\r\n";
			}
			s << "  </div>\r\n";
		}

		// filter
		std::vector<const i2p::client::AddressBookEntry *> list;
		list.reserve (entries.size ());
		for (const auto& it: entries)
		{
			if (view == "new" && !it.added) continue;
			if (view == "all" && !letter.empty () && AddressBookLetter (it.name) != letter[0]) continue;
			if (!queryLower.empty ())
			{
				if (!boost::algorithm::icontains (it.name, queryLower) &&
					(queryB32.empty () || it.address.ToBase32 ().find (queryB32) == std::string::npos))
					continue;
			}
			list.push_back (&it);
		}
		if (view == "new")
			std::stable_sort (list.begin (), list.end (), [](const auto * a, const auto * b) { return a->added > b->added; });

		size_t numPages = (list.size () + ADDRESSBOOK_PAGE_SIZE - 1) / ADDRESSBOOK_PAGE_SIZE;
		if (numPages && pageNum > numPages) pageNum = numPages;
		size_t first = (pageNum - 1) * ADDRESSBOOK_PAGE_SIZE;
		size_t last = std::min (first + ADDRESSBOOK_PAGE_SIZE, list.size ());

		if (!query.empty ())
			s << "  <p class=\"field-hint\">" << list.size () << " matches for &quot;" << HtmlEscape (query) << "&quot;</p>\r\n";
		if (list.empty ())
		{
			if (view == "new")
				s << "  <div class=\"empty-note\">No new hosts yet. Hosts added by subscription updates, jump links or lookups after the initial download appear here.</div>\r\n";
			else
				s << "  <div class=\"empty-note\">No hosts found.</div>\r\n";
		}
		else
		{
			s << "  <table>\r\n<thead><tr><th>Host</th><th>Destination</th>" << (view == "new" ? "<th>Added</th>" : "") << "</tr></thead>\r\n<tbody>\r\n";
			for (size_t i = first; i < last; i++)
			{
				const auto& e = *list[i];
				std::string b32 = e.address.ToBase32 ();
				s << "<tr><td>";
				if (IsLinkableHostName (e.name))
					s << "<a href=\"http://" << e.name << "/\" target=\"_blank\" rel=\"noopener noreferrer\">" << e.name << "</a>";
				else
					s << HtmlEscape (e.name);
				s << "</td><td class=\"tableitem\">";
				if (!b32.empty ())
					s << "<a href=\"http://" << b32 << ".b32.i2p/\" target=\"_blank\" rel=\"noopener noreferrer\">" << b32 << ".b32.i2p</a>";
				else
					s << "invalid";
				s << "</td>";
				if (view == "new")
					s << "<td class=\"tableitem\">" << FormatLocalTime (e.added) << "</td>";
				s << "</tr>\r\n";
			}
			s << "</tbody>\r\n  </table>\r\n";
			if (numPages > 1)
			{
				s << "  <div class=\"actions-row mt-12\">\r\n";
				if (pageNum > 1)
					s << "    <a class=\"btn btn-sm\" href=\"" << pageLink (view, letter, query, pageNum - 1) << "\">&#8592; Previous</a>\r\n";
				s << "    <span class=\"pill pill-muted\">Page " << pageNum << " of " << numPages << " &#183; "
				  << (first + 1) << "&#8211;" << last << " of " << list.size () << "</span>\r\n";
				if (pageNum < numPages)
					s << "    <a class=\"btn btn-sm\" href=\"" << pageLink (view, letter, query, pageNum + 1) << "\">Next &#8594;</a>\r\n";
				s << "  </div>\r\n";
			}
		}
		s << "  <p class=\"field-hint\">Links open through your browser's I2P HTTP proxy.</p>\r\n"
		  << "</section>\r\n";
	}

	void ShowTransitTunnels (std::stringstream& s)
	{
		if (i2p::tunnel::tunnels.CountTransitTunnels())
		{
			s << "<b>" << tr("Transit Tunnels") << ":</b><br>\r\n";
			s << "<table>\r\n";
			s << "<thead><tr><th>&#8658;</th><th>ID</th><th>&#8658;</th><th>" << tr("Amount") << "</th><th>" << tr("Next") << "</th></tr></thead>\r\n";
			s << "<tbody class=\"tableitem\">\r\n";
			for (const auto& it: i2p::tunnel::tunnels.GetTransitTunnelsList ())
			{
				s << "<tr class=\"tcell_center\">";
				if (std::dynamic_pointer_cast<i2p::tunnel::TransitTunnelGateway>(it))
					s << "<td> &nbsp;</td><td class=\"tcell_right\">" << std::setw(10) << it->GetTunnelID () << "</td><td>&#8658;</td>";
				else if (std::dynamic_pointer_cast<i2p::tunnel::TransitTunnelEndpoint>(it))
					s << "<td>&#8658;</td><td class=\"tcell_right\">" << std::setw(10) << it->GetTunnelID () << "</td><td> &nbsp;</td>";
				else
					s << "<td>&#8658;</td><td class=\"tcell_right\">" << std::setw(10) << it->GetTunnelID () << "</td><td>&#8658;</td>";
				s << "<td class=\"tcell_right\">";
				ShowTraffic(s, it->GetNumTransmittedBytes ());
				s << "</td>";
				s << "<td class=\"tcell_left\">&nbsp;" << it->GetNextPeerName () << "</td>";
				s << "</tr>\r\n";
			}
			s << "</tbody>\r\n</table>\r\n<br>\r\n";
		}
		else
		{
			s << "<b>" << tr("Transit Tunnels") << ":</b> ";
			/* Message on transit tunnels page */
			s << tr("no transit tunnels currently built") << ".<br>\r\n";
		}
	}

	template<typename Sessions>
	static void ShowTransportSessions (std::stringstream& s, const Sessions& sessions, const std::string name)
	{
		auto comp = [](typename Sessions::mapped_type a, typename Sessions::mapped_type b)
			{ return a->GetRemoteEndpoint() < b->GetRemoteEndpoint(); };
		std::set<typename Sessions::mapped_type, decltype(comp)> sortedSessions(comp);
		for (const auto& it : sessions)
		{
			auto ret = sortedSessions.insert(it.second);
			if (!ret.second)
				LogPrint(eLogError, "HTTPServer: Duplicate remote endpoint detected: ", (*ret.first)->GetRemoteEndpoint());
		}
		std::stringstream tmp_s, tmp_s6; uint16_t cnt = 0, cnt6 = 0;
		for (const auto& it: sortedSessions)
		{
			auto endpoint = it->GetRemoteEndpoint ();
			if (it && it->IsEstablished () && endpoint.address ().is_v4 ())
			{
				tmp_s << "<div class=\"listitem\">\r\n";
				if (it->IsOutgoing ()) tmp_s << " &#8658; ";
				else tmp_s << " &nbsp; ";
				tmp_s << i2p::data::GetIdentHashAbbreviation (it->GetRemoteIdentity ()->GetIdentHash ()) << ": "
					<< endpoint.address ().to_string () << ":" << endpoint.port ();
				if (!it->IsOutgoing ()) tmp_s << " &#8658; ";
				else tmp_s << " &nbsp; ";
				tmp_s << " [" << it->GetNumSentBytes () << ":" << it->GetNumReceivedBytes () << "]";
				if (it->GetRelayTag ())
					tmp_s << " [itag:" << it->GetRelayTag () << "]";
				if (it->GetSendQueueSize () > 0)
					tmp_s << " [queue:" << it->GetSendQueueSize () << "]";
				if (it->IsSlow ()) tmp_s << " [slow]";
				if (it->GetVersion () > 2) tmp_s << " [pq=" << (int)it->GetVersion () << "]";
				tmp_s << "</div>\r\n" << std::endl;
				cnt++;
			}
			if (it && it->IsEstablished () && endpoint.address ().is_v6 ())
			{
				tmp_s6 << "<div class=\"listitem\">\r\n";
				if (it->IsOutgoing ()) tmp_s6 << " &#8658; ";
				else tmp_s6 << " &nbsp; ";
				tmp_s6 << i2p::data::GetIdentHashAbbreviation (it->GetRemoteIdentity ()->GetIdentHash ()) << ": "
					<< "[" << endpoint.address ().to_string () << "]:" << endpoint.port ();
				if (!it->IsOutgoing ()) tmp_s6 << " &#8658; ";
				else tmp_s6 << " &nbsp; ";
				tmp_s6 << " [" << it->GetNumSentBytes () << ":" << it->GetNumReceivedBytes () << "]";
				if (it->GetRelayTag ())
					tmp_s6 << " [itag:" << it->GetRelayTag () << "]";
				if (it->GetSendQueueSize () > 0)
					tmp_s6 << " [queue:" << it->GetSendQueueSize () << "]";
				if (it->IsSlow ()) tmp_s6 << " [slow]";
				if (it->GetVersion () > 2) tmp_s6 << " [pq=" << (int)it->GetVersion () << "]";
				tmp_s6 << "</div>\r\n" << std::endl;
				cnt6++;
			}
		}
		if (!tmp_s.str ().empty ())
		{
			s << "<div class='slide'><label for='slide_" << boost::algorithm::to_lower_copy(name) << "'><b>" << name
			  << "</b> ( " << cnt << " )</label>\r\n"
			  << "<input type=\"checkbox\" id=\"slide_" << boost::algorithm::to_lower_copy(name) << "\" />\r\n"
			  << "<div class=\"slidecontent list\">\r\n\r\n"
			  << tmp_s.str ()
			  << "<div class=\"listitem\">\r\n"
			  << "&nbsp; </div>\r\n" << std::endl
			  << "</div>\r\n</div>\r\n\r\n";
		}
		if (!tmp_s6.str ().empty ())
		{
			s << "<div class='slide'><label for='slide_" << boost::algorithm::to_lower_copy(name) << "v6'><b>" << name
			  << "v6</b> ( " << cnt6 << " )</label>\r\n"
			  << "<input type=\"checkbox\" id=\"slide_" << boost::algorithm::to_lower_copy(name) << "v6\" />\r\n"
			  << "<div class=\"slidecontent list\">\r\n\r\n"
			  << tmp_s6.str ()
			  << "<div class=\"listitem\">\r\n"
			  << "&nbsp; </div>\r\n" << std::endl
			  << "</div>\r\n</div>\r\n\r\n";
		}
	}

	void ShowTransports (std::stringstream& s)
	{
		s << "<b>" << tr("Transports") << ":</b><br>\r\n";
		auto ntcp2Server = i2p::transport::transports.GetNTCP2Server ();
		if (ntcp2Server)
		{
			auto sessions = ntcp2Server->GetNTCP2Sessions ();
			if (!sessions.empty ())
				ShowTransportSessions (s, sessions, "NTCP2");
		}
		auto ssu2Server = i2p::transport::transports.GetSSU2Server ();
		if (ssu2Server)
		{
			i2p::transport::SSU2Server::SSU2Sessions sessions;
			auto ssu2SessionsReady = ssu2Server->GetSSU2Sessions (sessions);
			if (ssu2SessionsReady.wait_for (std::chrono::seconds (HTTP_PAGE_WAIT_TIMEOUT)) == std::future_status::ready)
			{
				if (!sessions.empty ())
					ShowTransportSessions (s, sessions, "SSU2");
			}
			else
				s << "<b>SSU2</b>: " << tr("Sessions are not available") << "<br>\r\n";
		}
	}

	void ShowSAMSessions (std::stringstream& s)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		auto sam = i2p::client::context.GetSAMBridge ();
		if (!sam)
		{
			ShowError(s, tr("SAM disabled"));
			return;
		}

		auto samSessions = sam->GetSessionsList ();
		if (samSessions.size ())
		{
			s << "<b>" << tr("SAM sessions") << ":</b><br>\r\n<div class=\"list\">\r\n";
			for (auto& it: samSessions)
			{
				auto& name = it.second->GetLocalDestination ()->GetNickname ();
				auto sam_id = i2p::data::ByteStreamToBase64 ((const uint8_t *)it.first.data (), it.first.length ()); // base64, becuase session name might be UTF-8
				s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_SAM_SESSION << "&sam_id=" << sam_id << "\">";
				s << HtmlEscape (name) << " (" << HtmlEscape (it.first) << ")</a></div>\r\n" << std::endl;
			}
			s << "</div>\r\n<br>\r\n";
		}
		else
		{
			s << "<b>" << tr("SAM sessions") << ":</b> ";
			/* Message on SAM sessions page */
			s << tr("no sessions currently running") << ".<br>\r\n";
		}
	}

	void ShowSAMSession (std::stringstream& s, const std::string& id)
	{
		auto sam = i2p::client::context.GetSAMBridge ();
		if (!sam)
		{
			ShowError(s, tr("SAM disabled"));
			return;
		}
		if (id.empty ())
		{
			ShowError(s, tr("No sam_id"));
			return;
		}
		std::vector<uint8_t> sam_id(id.length ()); // id is in base64
		size_t l = i2p::data::Base64ToByteStream (id, sam_id.data (), sam_id.size ());
		if (!l)
		{
			ShowError(s, tr("Invalid sam_id"));
			return;
		}
		auto session = sam->FindSession ( { (const char *)sam_id.data (), l });
		if (!session)
		{
			ShowError(s, tr("SAM session not found"));
			return;
		}

		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		s << "<b>" << tr("SAM Session") << ":</b><br>\r\n<div class=\"list\">\r\n";
		auto& ident = session->GetLocalDestination ()->GetIdentHash();
		s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
		s << i2p::client::context.GetAddressBook ().ToAddress(ident) << "</a></div>\r\n";
		s << "</div>\r\n<br>\r\n";
		s << "<b>" << tr("Streams") << ":</b><br>\r\n<div class=\"list\">\r\n";
		for (const auto& it: sam->ListSockets({ (const char *)sam_id.data (), l }))
		{
			s << "<div class=\"listitem\">";
			switch (it->GetSocketType ())
			{
				case i2p::client::SAMSocketType::eSAMSocketTypeSession  : s << "session";  break;
				case i2p::client::SAMSocketType::eSAMSocketTypeStream   : s << "stream";   break;
				case i2p::client::SAMSocketType::eSAMSocketTypeAcceptor : s << "acceptor"; break;
				case i2p::client::SAMSocketType::eSAMSocketTypeForward  : s << "forward";  break;
				default: s << "unknown"; break;
			}
			if (it->GetSocketType () != i2p::client::SAMSocketType::eSAMSocketTypeTerminated && it->GetSocket ().is_open ())
				s << " [" << it->GetRemoteEndpointStr () << "]";
			s << "</div>\r\n";
		}
		s << "</div>\r\n";
	}

	void ShowI2PTunnels (std::stringstream& s)
	{
		std::string webroot; i2p::config::GetOption("http.webroot", webroot);

		auto clientTunnels = i2p::client::context.GetClientTunnels ();
		auto httpProxy = i2p::client::context.GetHttpProxy ();
		auto socksProxy = i2p::client::context.GetSocksProxy ();
		if (!clientTunnels.empty () || httpProxy || socksProxy)
		{
			s << "<b>" << tr("Client Tunnels") << ":</b><br>\r\n<div class=\"list\">\r\n";
			if (!clientTunnels.empty ())
			{
				for (auto& it: clientTunnels)
				{
					auto& ident = it.second->GetLocalDestination ()->GetIdentHash();
					s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
					s << it.second->GetName () << "</a> &#8656; ";
					s << i2p::client::context.GetAddressBook ().ToAddress(ident);
					auto dest = it.second->GetRemoteDestination (); // local endpoint and target destination, issue #1877
					if (!dest.empty ())
					{
						s << " (" << it.first.address ().to_string () << ":" << it.first.port () << " &#8658; " << HtmlEscape (dest);
						if (it.second->GetRemoteDestinationPort ())
							s << ":" << it.second->GetRemoteDestinationPort ();
						s << ")";
					}
					s << "</div>\r\n"<< std::endl;
				}
			}
			if (httpProxy)
			{
				auto& ident = httpProxy->GetLocalDestination ()->GetIdentHash();
				s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
				s << "HTTP " << tr("Proxy") << "</a> &#8656; ";
				s << i2p::client::context.GetAddressBook ().ToAddress(ident);
				s << "</div>\r\n"<< std::endl;
			}
			if (socksProxy)
			{
				auto& ident = socksProxy->GetLocalDestination ()->GetIdentHash();
				s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
				s << "SOCKS " << tr("Proxy") << "</a> &#8656; ";
				s << i2p::client::context.GetAddressBook ().ToAddress(ident);
				s << "</div>\r\n"<< std::endl;
			}
			s << "</div>\r\n<br>\r\n";
		}

		auto serverTunnels = i2p::client::context.GetServerTunnels ();
		if (!serverTunnels.empty ()) {
			s << "<br>\r\n<b>" << tr("Server Tunnels") << ":</b><br>\r\n<div class=\"list\">\r\n";
			for (auto& it: serverTunnels)
			{
				auto& ident = it.second->GetLocalDestination ()->GetIdentHash();
				s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
				s << it.second->GetName () << "</a> &#8658; ";
				s << i2p::client::context.GetAddressBook ().ToAddress(ident);
				s << ":" << it.second->GetLocalPort ();
				s << "</a></div>\r\n"<< std::endl;
			}
			s << "</div>\r\n<br>\r\n";
		}

		auto clientForwards = i2p::client::context.GetClientForwards ();
		if (!clientForwards.empty ())
		{
			s << "<br>\r\n<b>" << tr("Client Forwards") << ":</b><br>\r\n<div class=\"list\">\r\n";
			for (auto& it: clientForwards)
			{
				auto& ident = it.second->GetLocalDestination ()->GetIdentHash();
				s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
				s << it.second->GetName () << "</a> &#8656; ";
				s << i2p::client::context.GetAddressBook ().ToAddress(ident);
				s << "</div>\r\n"<< std::endl;
			}
			s << "</div>\r\n<br>\r\n";
		}
		auto serverForwards = i2p::client::context.GetServerForwards ();
		if (!serverForwards.empty ())
		{
			s << "<br>\r\n<b>" << tr("Server Forwards") << ":</b><br>\r\n<div class=\"list\">\r\n";
			for (auto& it: serverForwards)
			{
				auto& ident = it.second->GetLocalDestination ()->GetIdentHash();
				s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
				s << it.second->GetName () << "</a> &#8656; ";
				s << i2p::client::context.GetAddressBook ().ToAddress(ident);
				s << "</div>\r\n"<< std::endl;
			}
			s << "</div>\r\n<br>\r\n";
		}
#ifndef NO_TORRENTS
		auto findTunnelEndpoint = [](const std::string& tunnelname) -> std::pair<uint16_t, std::string>
			{
				LogPrint(eLogDebug,"HTTPServer: GetTorrentsRPC");
				for (auto [port, server] : i2p::client::context.GetTorrentsRPCServers())
				{
					if (!server)
					{
						LogPrint(eLogError,"HTTPServer: GetTorrentsRPCServers return nothing");
						continue;
					}
					for (const auto& [rpcPath, weakTunnel] : server->GetTunnels())
					{
						if (auto tunnel = weakTunnel.lock())
						{
							LogPrint(eLogDebug, "HTTPServer: TUNNEL_OPENJS", tunnel->GetName());
							if (tunnel->GetName() == tunnelname)
							{
								uint16_t rpcPort = server->GetAcceptor().local_endpoint().port();
								return { rpcPort, rpcPath };
							}
						}
					}
				}
				return { 0, "" };
		};

		auto torrentsTunnels = i2p::client::context.GetTorrentsTunnels ();
		if (!torrentsTunnels.empty ())
		{
			s << "<br>\r\n<b>" << tr("Torrents") << ":</b><br>\r\n<div class=\"list\">\r\n";
			for (auto& it: torrentsTunnels)
			{
				auto& ident = it.second->GetLocalDestination ()->GetIdentHash();
				s << "<div class=\"listitem\"><a href=\"" << webroot << "?page=" << HTTP_PAGE_LOCAL_DESTINATION << "&b32=" << ident.ToBase32 () << "\">";
				s << it.second->GetName () << "</a> &#8656; ";
				s << i2p::client::context.GetAddressBook ().ToAddress(ident);

				auto [rpcPort, rpcPath] = findTunnelEndpoint(it.second-> GetName());
				if (rpcPort && rpcPath.length() && it.second-> SupportsWeb()) {
					auto webPath = rpcPath;
					if (webPath.ends_with ("/rpc"))
						webPath.erase(webPath.size() - 4); // removing "/rpc" suffix

					s << " <a " << BuildTorrentsWebLinkAttrs (rpcPort, webPath) << "> | Web Panel</a>";
				}
				s << "</div>\r\n"<< std::endl;
			}
			s << "</div>\r\n<br>\r\n";
		}
#endif
	}

	HTTPConnection::HTTPConnection (std::string hostname, std::shared_ptr<boost::asio::ip::tcp::socket> socket):
		m_Socket (socket), m_BufferLen (0), expected_host(hostname)
	{
		/* cache options */
		i2p::config::GetOption("http.auth", needAuth);
		i2p::config::GetOption("http.user", user);
		i2p::config::GetOption("http.pass", pass);
	}

	void HTTPConnection::Receive ()
	{
		if (m_BufferLen >= HTTP_CONNECTION_BUFFER_SIZE)
		{
			Terminate (boost::system::error_code ());
			return;
		}
		m_Socket->async_read_some (boost::asio::buffer (m_Buffer + m_BufferLen, HTTP_CONNECTION_BUFFER_SIZE - m_BufferLen),
			std::bind(&HTTPConnection::HandleReceive, shared_from_this (),
				std::placeholders::_1, std::placeholders::_2));
	}

	void HTTPConnection::HandleReceive (const boost::system::error_code& ecode, std::size_t bytes_transferred)
	{
		if (ecode) {
			if (ecode != boost::asio::error::operation_aborted)
				Terminate (ecode);
			return;
		}
		if (bytes_transferred <= HTTP_CONNECTION_BUFFER_SIZE - m_BufferLen)
			m_BufferLen += bytes_transferred;
		else
			m_BufferLen = HTTP_CONNECTION_BUFFER_SIZE;
		m_Buffer[m_BufferLen] = '\0';

		if (!RunRequest ())
			Receive ();
	}

	bool HTTPConnection::RunRequest ()
	{
		HTTPReq request;
		int ret = request.parse(m_Buffer);
		if (ret < 0) {
			m_Buffer[0] = '\0';
			m_BufferLen = 0;
			Terminate (boost::system::error_code ());
			return true; /* error */
		}
		if (ret == 0)
			return false; /* need more data */

		std::string_view body;
		if (request.method == "POST")
		{
			size_t contentLen = 0;
			auto clHeader = request.GetHeader ("Content-Length");
			if (!clHeader.empty ())
			{
				try
				{
					unsigned long parsed = std::stoul (clHeader);
					if (parsed > HTTP_CONNECTION_BUFFER_SIZE - (size_t)ret)
					{
						HTTPRes res;
						res.code = 413;
						SendReply (std::move (res), "Request entity too large", "text/plain");
						return true;
					}
					contentLen = (size_t)parsed;
				}
				catch (const std::exception&)
				{
					HTTPRes res;
					res.code = 400;
					SendReply (std::move (res), "Invalid Content-Length", "text/plain");
					return true;
				}
			}
			if (m_BufferLen < (size_t)ret + contentLen)
				return false; /* wait for complete POST body */
			body = std::string_view (m_Buffer + ret, contentLen);
		}

		HandleRequest (request, body);
		return true; /* reply dispatched; Terminate will close socket on write completion */
	}

	void HTTPConnection::Terminate (const boost::system::error_code& ecode)
	{
		if (ecode == boost::asio::error::operation_aborted)
			return;
		boost::system::error_code ignored_ec;
		m_Socket->shutdown(boost::asio::ip::tcp::socket::shutdown_both, ignored_ec);
		m_Socket->close ();
	}

	// Basic auth brute force protection, per client address (only touched from the webconsole thread)
	struct AuthFailureEntry
	{
		int count = 0;
		uint64_t lastFailure = 0;
		uint64_t lockedUntil = 0;
	};
	static std::unordered_map<std::string, AuthFailureEntry> g_AuthFailures;
	constexpr int WEBCONSOLE_AUTH_MAX_FAILURES = 10;
	constexpr uint64_t WEBCONSOLE_AUTH_FAILURE_WINDOW = 600; // seconds
	constexpr uint64_t WEBCONSOLE_AUTH_LOCKOUT = 300; // seconds
	constexpr size_t WEBCONSOLE_AUTH_MAX_TRACKED = 1024;

	std::string HTTPConnection::GetClientAddress (const HTTPReq & req) const
	{
		boost::system::error_code ec;
		auto ep = m_Socket->remote_endpoint (ec);
		if (ec) return "unknown";
		std::string forwardedFor, trustedProxies;
		for (const auto& it: req.headers)
			if (boost::iequals (it.first, "X-Forwarded-For"))
				forwardedFor += (forwardedFor.empty () ? "" : ",") + it.second;
		i2p::config::GetOption ("http.trustedproxies", trustedProxies);
		return i2p::http::GetClientAddress (ep.address (), forwardedFor, trustedProxies);
	}

	uint64_t HTTPConnection::GetAuthLockoutRemaining (const std::string& client) const
	{
		auto it = g_AuthFailures.find (client);
		if (it == g_AuthFailures.end ()) return 0;
		auto now = i2p::util::GetSecondsSinceEpoch ();
		return it->second.lockedUntil > now ? it->second.lockedUntil - now : 0;
	}

	bool HTTPConnection::CheckAuth (const HTTPReq & req, const std::string& client)
	{
		// credentials are accepted from the Authorization header only (never from the URL)
		auto provided = req.GetHeader ("Authorization");
		if (provided.empty ())
			return false; // first browser probe, not a failed attempt

		std::string expected = i2p::http::CreateBasicAuthorizationString (user, pass);
		if (provided.size () == expected.size () &&
			!CRYPTO_memcmp (provided.data (), expected.data (), expected.size ()))
		{
			g_AuthFailures.erase (client);
			return true;
		}

		auto now = i2p::util::GetSecondsSinceEpoch ();
		if (g_AuthFailures.size () >= WEBCONSOLE_AUTH_MAX_TRACKED && !g_AuthFailures.count (client))
		{
			for (auto it = g_AuthFailures.begin (); it != g_AuthFailures.end ();)
				if (it->second.lockedUntil <= now && now > it->second.lastFailure + WEBCONSOLE_AUTH_FAILURE_WINDOW)
					it = g_AuthFailures.erase (it);
				else
					++it;
			if (g_AuthFailures.size () >= WEBCONSOLE_AUTH_MAX_TRACKED)
				g_AuthFailures.erase (g_AuthFailures.begin ());
		}
		auto& entry = g_AuthFailures[client];
		if (now > entry.lastFailure + WEBCONSOLE_AUTH_FAILURE_WINDOW)
			entry.count = 0;
		entry.count++;
		entry.lastFailure = now;
		if (entry.count >= WEBCONSOLE_AUTH_MAX_FAILURES)
		{
			entry.lockedUntil = now + WEBCONSOLE_AUTH_LOCKOUT;
			entry.count = 0;
			LogPrint(eLogWarning, "HTTPServer: Too many auth failures from ", client, ", locked out for ", WEBCONSOLE_AUTH_LOCKOUT, " seconds");
		}
		else
			LogPrint(eLogWarning, "HTTPServer: Auth failure from ", client);
		return false;
	}

	// Fetch Metadata resource isolation: modern browsers label every request with its initiator.
	// Cross-site requests may only be plain top-level navigations (links, bookmarks);
	// requests without these headers (old browsers, curl, scripts) are left to the other checks.
	static bool IsAllowedByFetchMetadata (const HTTPReq& req)
	{
		auto site = req.GetHeader ("Sec-Fetch-Site");
		if (site.empty () || site == "same-origin" || site == "none")
			return true;
		return req.method == "GET" && req.GetHeader ("Sec-Fetch-Mode") == "navigate" &&
			req.GetHeader ("Sec-Fetch-Dest") == "document";
	}

	void HTTPConnection::HandleAsset (const std::string& name, const std::string& version, HTTPRes& res)
	{
		const std::string * content = nullptr;
		const char * type = nullptr;
		if (name == "console.css") { content = &GetConsoleCSS (); type = "text/css; charset=utf-8"; }
		else if (name == "console.js") { content = &consoleJS; type = "text/javascript; charset=utf-8"; }
		if (!content)
		{
			res.code = 404;
			SendReply (std::move (res), "not found", "text/plain; charset=utf-8");
			return;
		}
		res.code = 200;
		// versioned URLs change with the content, so they may be cached for good
		res.add_header ("Cache-Control", (version == AssetVersion (*content)) ? "private, max-age=31536000, immutable" : "no-cache");
		SendReply (std::move (res), *content, type);
	}

	void HTTPConnection::HandleRequest (const HTTPReq & req, std::string_view body)
	{
		HTTPRes res;
		LogPrint(eLogDebug, "HTTPServer: Request: ", req.method, " ", req.uri);

		if (!IsAllowedByFetchMetadata (req))
		{
			LogPrint(eLogWarning, "HTTPServer: Rejected cross-site ", req.method, " request (Sec-Fetch-Site: ", req.GetHeader ("Sec-Fetch-Site"), ")");
			res.code = 403;
			SendReply(std::move (res), "cross-site request rejected", "text/plain; charset=utf-8");
			return;
		}

		if (needAuth)
		{
			auto client = GetClientAddress (req);
			auto lockout = GetAuthLockoutRemaining (client);
			if (lockout > 0)
			{
				res.code = 429;
				res.add_header("Retry-After", std::to_string (lockout));
				SendReply(std::move (res), "too many failed login attempts, try again later", "text/plain; charset=utf-8");
				return;
			}
			if (!CheckAuth(req, client))
			{
				res.code = 401;
				res.add_header("WWW-Authenticate", "Basic realm=\"WebAdmin\", charset=\"UTF-8\"");
				SendReply(std::move (res), "");
				return;
			}
		}

		bool strictheaders;
		i2p::config::GetOption("http.strictheaders", strictheaders);
		if (strictheaders)
		{
			std::string http_hostname;
			i2p::config::GetOption("http.hostname", http_hostname);
			auto host = req.GetHeader("Host");
			auto idx = host.find(':');
			/* strip out port so it's just host */
			if (idx != std::string::npos && idx > 0)
				host = host.substr(0, idx);
			// a web site can't rebind these names, and in Docker the listen address is 0.0.0.0
			bool isLoopback = host == "localhost" || host == "127.0.0.1";
			if (!(isLoopback || host == expected_host || host == http_hostname))
			{
				/* deny request as it's from a non whitelisted hostname */
				res.code = 403;
				SendReply(std::move (res), "host mismatch");
				return;
			}
		}

		std::map<std::string, std::string> queryParams;
		URL parsedUrl;
		parsedUrl.parse (req.uri);
		parsedUrl.parse_query (queryParams);
		std::string page = queryParams.count ("page") ? queryParams["page"] : "";

		if (queryParams.count ("asset"))
		{
			HandleAsset (queryParams["asset"], queryParams.count ("v") ? queryParams["v"] : "", res);
			return;
		}

		if (page == HTTP_PAGE_API_STATS)
		{
			res.code = 200;
			HandleApiStats (res);
			return;
		}

		bool isCommand = (req.method == "POST") || (queryParams.count ("cmd") > 0);
		std::string activePage = isCommand ? std::string (HTTP_PAGE_COMMANDS) : page;
		if (isCommand && req.method == "POST")
		{
			std::map<std::string, std::string> bodyParams;
			ParseFormUrlEncoded (body, bodyParams);
			if (bodyParams["cmd"].starts_with ("addressbook_"))
				activePage = HTTP_PAGE_ADDRESSBOOK;
		}

		res.code = 200;
		std::stringstream s;
		ShowPageHead (s, activePage);
		if (isCommand && req.method != "POST")
		{
			// state-changing commands are never accepted from links or GET forms
			res.code = 405;
			res.add_header ("Allow", "POST");
			ShowError (s, tr("Commands must be submitted with POST"));
		}
		else if (isCommand)
			HandleCommand (req, body, res, s);
		else if (!page.empty ())
			HandlePage (req, res, s);
		else
			ShowStatus (s, true, i2p::http::OutputFormatEnum::forWebConsole);
		ShowPageTail (s);

		SendReply (std::move (res), s.str ());
	}

	void HTTPConnection::HandleApiStats (HTTPRes& res)
	{
		auto health = EvaluateRouterHealth ();
		auto procStats = GetProcessStats ();
		auto tsum = GetTorrentsSummary ();
		auto history = GetMetricsHistory ();

		std::stringstream upStr, net4Str, net6Str;
		ShowUptime (upStr, i2p::context.GetUptime ());
		if (i2p::context.SupportsV4 () || i2p::context.GetStatus () != eRouterStatusUnknown)
			ShowNetworkStatus (net4Str, i2p::context.GetStatus (), i2p::context.GetTesting (), i2p::context.GetError ());
		if (i2p::context.SupportsV6 ())
			ShowNetworkStatus (net6Str, i2p::context.GetStatusV6 (), i2p::context.GetTestingV6 (), i2p::context.GetErrorV6 ());

		std::ostringstream j;
		j.imbue (std::locale::classic ());
		j << std::fixed << std::setprecision (2);
		j << "{";
		j << "\"version\":\"" << JsonEscape (VERSION) << "\",";
		j << "\"uptime\":" << i2p::context.GetUptime () << ",";
		j << "\"uptimeStr\":\"" << JsonEscape (upStr.str ()) << "\",";
		j << "\"net4\":\"" << JsonEscape (net4Str.str ()) << "\",";
		j << "\"net6\":\"" << JsonEscape (net6Str.str ()) << "\",";
		j << "\"inKBps\":" << ((double)i2p::transport::transports.GetInBandwidth15s () / 1024.0) << ",";
		j << "\"outKBps\":" << ((double)i2p::transport::transports.GetOutBandwidth15s () / 1024.0) << ",";
		j << "\"transitKBps\":" << ((double)i2p::transport::transports.GetTransitBandwidth15s () / 1024.0) << ",";
		j << "\"totalIn\":" << i2p::transport::transports.GetTotalReceivedBytes () << ",";
		j << "\"totalOut\":" << i2p::transport::transports.GetTotalSentBytes () << ",";
		j << "\"totalTransit\":" << i2p::transport::transports.GetTotalTransitTransmittedBytes () << ",";
		j << "\"bwLimit\":" << i2p::context.GetBandwidthLimit () << ",";
		j << "\"shareRatio\":" << i2p::context.GetShareRatio () << ",";
		j << "\"tcsr\":" << i2p::tunnel::tunnels.GetPreciseTunnelCreationSuccessRate () << ",";
		j << "\"totalTcsr\":" << i2p::tunnel::tunnels.GetTotalTunnelCreationSuccessRate () << ",";
		j << "\"peers\":" << i2p::transport::transports.GetNumPeers () << ",";
		j << "\"routers\":" << i2p::data::netdb.GetNumRouters () << ",";
		j << "\"floodfills\":" << i2p::data::netdb.GetNumFloodfills () << ",";
		j << "\"leasesets\":" << i2p::data::netdb.GetNumLeaseSets () << ",";
		j << "\"clientTunnels\":" << (i2p::tunnel::tunnels.CountInboundTunnels () + i2p::tunnel::tunnels.CountOutboundTunnels ()) << ",";
		j << "\"transitTunnels\":" << i2p::tunnel::tunnels.CountTransitTunnels () << ",";
		j << "\"maxTransit\":" << i2p::tunnel::tunnels.GetMaxNumTransitTunnels () << ",";
		j << "\"congestion\":" << i2p::tunnel::tunnels.GetCongestionLevel () << ",";
		j << "\"queue\":" << i2p::tunnel::tunnels.GetQueueSize () << ",";
		j << "\"tbmQueue\":" << i2p::tunnel::tunnels.GetTBMQueueSize () << ",";
		j << "\"rssKB\":" << procStats.rssKB << ",";
		j << "\"openFds\":" << procStats.openFds << ",";
		j << "\"torrents\":{\"enabled\":" << (tsum.enabled ? "true" : "false")
		  << ",\"total\":" << tsum.total
		  << ",\"downloading\":" << tsum.downloading
		  << ",\"seeding\":" << tsum.seeding
		  << ",\"downBps\":" << tsum.downBps
		  << ",\"upBps\":" << tsum.upBps << "},";
		j << "\"health\":{\"overall\":\"" << JsonEscape (health.overall)
		  << "\",\"headline\":\"" << JsonEscape (health.headline)
		  << "\",\"summary\":\"" << JsonEscape (health.summary) << "\",\"checks\":[";
		for (size_t i = 0; i < health.checks.size (); ++i)
		{
			if (i) j << ",";
			j << "{\"label\":\"" << JsonEscape (health.checks[i].label)
			  << "\",\"status\":\"" << JsonEscape (health.checks[i].status)
			  << "\",\"detail\":\"" << JsonEscape (health.checks[i].detail) << "\"}";
		}
		j << "]},\"history\":[";
		for (size_t i = 0; i < history.size (); ++i)
		{
			if (i) j << ",";
			j << "{\"ts\":" << history[i].ts
			  << ",\"in\":" << history[i].inKBps
			  << ",\"out\":" << history[i].outKBps
			  << ",\"tr\":" << history[i].transitKBps
			  << ",\"tcsr\":" << history[i].tcsr
			  << ",\"peers\":" << history[i].peers
			  << ",\"ttun\":" << history[i].transitTunnels << "}";
		}
		j << "]}";

		res.add_header ("Cache-Control", "no-store");
		SendReply (std::move (res), j.str (), "application/json; charset=utf-8");
	}

	std::unordered_map<uint32_t, uint32_t> HTTPConnection::m_Tokens;

	uint32_t HTTPConnection::CreateToken ()
	{
		constexpr size_t MAX_WEBCONSOLE_TOKENS = 256;
		uint32_t token;
		RAND_bytes ((uint8_t *)&token, 4);
		token &= 0x7FFFFFFF; // clear first bit
		auto ts = i2p::util::GetSecondsSinceEpoch ();
		for (auto it = m_Tokens.begin (); it != m_Tokens.end (); )
		{
			if (ts > it->second + TOKEN_EXPIRATION_TIMEOUT)
				it = m_Tokens.erase (it);
			else
				++it;
		}
		while (m_Tokens.size () >= MAX_WEBCONSOLE_TOKENS)
		{
			auto oldest = m_Tokens.begin ();
			for (auto it = m_Tokens.begin (); it != m_Tokens.end (); ++it)
				if (it->second < oldest->second)
					oldest = it;
			m_Tokens.erase (oldest);
		}
		m_Tokens[token] = ts;
		return token;
	}

	void HTTPConnection::HandlePage (const HTTPReq& req, HTTPRes& res, std::stringstream& s)
	{
		std::map<std::string, std::string> params;
		std::string page("");
		URL url;

		url.parse(req.uri);
		url.parse_query(params);
		page = params["page"];

		if (page == HTTP_PAGE_TRANSPORTS)
			ShowTransports (s);
		else if (page == HTTP_PAGE_TUNNELS)
			ShowTunnels (s);
		else if (page == HTTP_PAGE_COMMANDS)
		{
			uint32_t token = CreateToken ();
			ShowCommands (s, token);
		}
		else if (page == HTTP_PAGE_TRANSIT_TUNNELS)
			ShowTransitTunnels (s);
		else if (page == HTTP_PAGE_LOCAL_DESTINATIONS)
			ShowLocalDestinations (s);
		else if (page == HTTP_PAGE_LOCAL_DESTINATION)
		{
			uint32_t token = CreateToken ();
			ShowLocalDestination (s, params["b32"], token);
		}
		else if (page == HTTP_PAGE_I2CP_LOCAL_DESTINATION)
			ShowI2CPLocalDestination (s, params["i2cp_id"]);
		else if (page == HTTP_PAGE_SAM_SESSIONS)
			ShowSAMSessions (s);
		else if (page == HTTP_PAGE_SAM_SESSION)
			ShowSAMSession (s, params["sam_id"]);
		else if (page == HTTP_PAGE_I2P_TUNNELS)
			ShowI2PTunnels (s);
		else if (page == HTTP_PAGE_LEASESETS)
			ShowLeasesSets(s);
		else if (page == HTTP_PAGE_LOGS)
		{
			uint32_t token = CreateToken ();
			ShowLogs (s, token, params["level"]);
		}
		else if (page == HTTP_PAGE_ADDRESSBOOK)
		{
			// only the subscriptions view has forms
			uint32_t token = (params["view"] == "subs") ? CreateToken () : 0;
			ShowAddressBook (s, params, token);
		}
		else {
			res.code = 400;
			ShowError(s, std::string (tr("Unknown page")) + ": " + HtmlEscape (page));
			return;
		}
	}

	void HTTPConnection::HandleCommand (const HTTPReq& req, std::string_view body, HTTPRes& res, std::stringstream& s)
	{
		std::map<std::string, std::string> params;
		URL url;

		url.parse(req.uri);
		url.parse_query(params);
		if (!body.empty ())
			ParseFormUrlEncoded (body, params);

		std::string webroot; i2p::config::GetOption("http.webroot", webroot);
		std::string redirect = std::to_string(COMMAND_REDIRECT_TIMEOUT) + "; url=" + webroot + "?page=commands";
		std::string token = params["token"];

		if (token.empty ())
		{
			ShowError(s, tr("Invalid token"));
			return;
		}
		int tokenValue;
		try { tokenValue = std::stoi (token); }
		catch (std::exception&)
		{
			ShowError(s, tr("Invalid token"));
			return;
		}
		auto tokenIt = m_Tokens.find (tokenValue);
		auto now = i2p::util::GetSecondsSinceEpoch ();
		if (tokenIt == m_Tokens.end () || now > tokenIt->second + TOKEN_EXPIRATION_TIMEOUT)
		{
			if (tokenIt != m_Tokens.end ())
				m_Tokens.erase (tokenIt);
			ShowError(s, tr("Invalid token"));
			return;
		}
		m_Tokens.erase (tokenIt); // single-use CSRF token

		std::string cmd = params["cmd"];
		if (cmd == HTTP_COMMAND_RUN_PEER_TEST)
			i2p::transport::transports.PeerTest ();
		else if (cmd == HTTP_COMMAND_RELOAD_TUNNELS_CONFIG)
			i2p::client::context.ReloadConfig ();
		else if (cmd == HTTP_COMMAND_ENABLE_TRANSIT)
			i2p::context.SetAcceptsTunnels (true);
		else if (cmd == HTTP_COMMAND_DISABLE_TRANSIT)
			i2p::context.SetAcceptsTunnels (false);

		else if (cmd == HTTP_COMMAND_SHUTDOWN_START)
		{
			i2p::context.SetAcceptsTunnels (false);
#if ((!defined(WIN32) && !defined(QT_GUI_LIB) && !defined(ANDROID)) || defined(ANDROID_BINARY))
			Daemon.gracefulShutdownInterval = 10*60;
#elif defined(WIN32_APP)
			i2p::win32::GracefulShutdown ();
#endif
		}
		else if (cmd == HTTP_COMMAND_SHUTDOWN_CANCEL)
		{
			i2p::context.SetAcceptsTunnels (true);
#if ((!defined(WIN32) && !defined(QT_GUI_LIB) && !defined(ANDROID)) || defined(ANDROID_BINARY))
			Daemon.gracefulShutdownInterval = 0;
#elif defined(WIN32_APP)
			i2p::win32::StopGracefulShutdown ();
#endif
		}
		else if (cmd == HTTP_COMMAND_SHUTDOWN_NOW)
		{
#ifndef WIN32_APP
			Daemon.running = false;
#else
			i2p::win32::StopWin32App ();
#endif
		}
		else if (cmd == HTTP_COMMAND_LOGLEVEL)
		{
			std::string level = params["level"];
			SetLogLevel (level);
		}
		else if (cmd == HTTP_COMMAND_KILLSTREAM)
		{
			std::string b32 = params["b32"];
			uint32_t streamID = 0;
			try { streamID = std::stoul(params["streamID"], nullptr); }
			catch (std::exception&) {} // invalid streamID stays 0, rejected below

			i2p::data::IdentHash ident;
			ident.FromBase32 (b32);
			auto dest = i2p::client::context.FindLocalDestination (ident);

			if (streamID)
			{
				if (dest)
				{
					if (dest->DeleteStream (streamID))
						s << "<b>" << tr("SUCCESS") << "</b>:&nbsp;" << tr("Stream closed") << "<br>\r\n<br>\r\n";
					else
						s << "<b>" << tr("ERROR") << "</b>:&nbsp;" << tr("Stream not found or already was closed") << "<br>\r\n<br>\r\n";
				}
				else
					s << "<b>" << tr("ERROR") << "</b>:&nbsp;" << tr("Destination not found") << "<br>\r\n<br>\r\n";
			}
			else
				s << "<b>" << tr("ERROR") << "</b>:&nbsp;" << tr("StreamID can't be null") << "<br>\r\n<br>\r\n";

			std::string safeB32 = dest ? ident.ToBase32 () : HtmlEscape (b32);
			s << "<a href=\"" << webroot << "?page=local_destination&b32=" << safeB32 << "\">" << tr("Return to destination page") << "</a><br>\r\n";
			s << "<p>" << tr("You will be redirected in %d seconds", COMMAND_REDIRECT_TIMEOUT) << "</b>";
			if (dest)
			{
				redirect = std::to_string(COMMAND_REDIRECT_TIMEOUT) + "; url=" + webroot + "?page=local_destination&b32=" + ident.ToBase32 ();
				res.add_header("Refresh", redirect.c_str());
			}
			return;
		}
		else if (cmd == HTTP_COMMAND_EXPIRELEASE)
		{
			std::string b32 = params["b32"];
			std::string lease = params["lease"];

			i2p::data::IdentHash ident, leaseident;
			ident.FromBase32 (b32);
			leaseident.FromBase32 (lease);
			auto dest = i2p::client::context.FindLocalDestination (ident);

			if (dest)
			{
				auto leaseset = dest->FindLeaseSet (leaseident);
				if (leaseset)
				{
					leaseset->ExpireLease ();
					s << "<b>" << tr("SUCCESS") << "</b>:&nbsp;" << tr("LeaseSet expiration time updated") << "<br>\r\n<br>\r\n";
				}
				else
					s << "<b>" << tr("ERROR") << "</b>:&nbsp;" << tr("LeaseSet is not found or already expired") << "<br>\r\n<br>\r\n";
			}
			else
				s << "<b>" << tr("ERROR") << "</b>:&nbsp;" << tr("Destination not found") << "<br>\r\n<br>\r\n";

			std::string safeB32 = dest ? ident.ToBase32 () : HtmlEscape (b32);
			s << "<a href=\"" << webroot << "?page=local_destination&b32=" << safeB32 << "\">" << tr("Return to destination page") << "</a><br>\r\n";
			s << "<p>" << tr("You will be redirected in %d seconds", COMMAND_REDIRECT_TIMEOUT) << "</b>";
			if (dest)
			{
				redirect = std::to_string(COMMAND_REDIRECT_TIMEOUT) + "; url=" + webroot + "?page=local_destination&b32=" + ident.ToBase32 ();
				res.add_header("Refresh", redirect.c_str());
			}
			return;
		}
		else if (cmd == HTTP_COMMAND_LIMITTRANSIT)
		{
			uint32_t limit = 0;
			try { limit = std::stoul(params["limit"], nullptr); }
			catch (std::exception&) {} // invalid limit stays 0, rejected below
			if (limit >= 2 && limit <= TRANSIT_TUNNELS_LIMIT)
				i2p::tunnel::tunnels.SetMaxNumTransitTunnels (limit);
			else {
				s << "<b>" << tr("ERROR") << "</b>:&nbsp;";
				s << tr("Transit tunnels count must be at least 2 and not exceed %d", TRANSIT_TUNNELS_LIMIT) << "\r\n<br><br>\r\n";
				s << "<a href=\"" << webroot << "?page=commands\">" << tr("Back to commands list") << "</a>\r\n<br>\r\n";
				s << "<p>" << tr("You will be redirected in %d seconds", COMMAND_REDIRECT_TIMEOUT) << "</b>";
				res.add_header("Refresh", redirect.c_str());
				return;
			}
		}
		else if (cmd == HTTP_COMMAND_GET_REG_STRING)
		{
			std::string b32 = params["b32"];
			std::string name = i2p::http::UrlDecode(params["name"]);

			i2p::data::IdentHash ident;
			ident.FromBase32 (b32);
			auto dest = i2p::client::context.FindLocalDestination (ident);

			if (dest)
			{
				bool validHostChars = !name.empty () && name.length () <= 253;
				for (unsigned char ch : name)
				{
					if (!std::isalnum (ch) && ch != '-' && ch != '.')
					{
						validHostChars = false;
						break;
					}
				}
				if (validHostChars && name.length () > 4 && name.ends_with (".i2p"))
				{
					if (!(name.length () >= 8 && name.ends_with (".b32.i2p")))
					{
						auto signatureLen = dest->GetIdentity ()->GetSignatureLen ();
						uint8_t * signature = new uint8_t[signatureLen];
						std::stringstream out;

						out << name << "=" << dest->GetIdentity ()->ToBase64 ();
						dest->Sign ((uint8_t *)out.str ().c_str (), out.str ().length (), signature);
						auto sig = i2p::data::ByteStreamToBase64 (signature, signatureLen);
						out << "#!sig=" << sig;
						m_FormAction = REG_I2P_ORIGIN;
						s << "<b>" << tr("SUCCESS") << "</b>:<br>\r\n<form action=\"" << REG_I2P_ORIGIN << "/add\" method=\"post\" rel=\"noreferrer\" target=\"_blank\">\r\n"
						     "<textarea readonly name=\"record\" cols=\"80\" rows=\"10\">" << HtmlEscape (out.str ()) << "</textarea>\r\n<br>\r\n<br>\r\n"
						     "<b>" << tr("Register at reg.i2p") << ":</b>\r\n<br>\r\n"
						     "<b>" << tr("Description") << ":</b>\r\n<input type=\"text\" maxlength=\"64\" name=\"desc\" placeholder=\"" << tr("A bit information about service on domain") << "\">\r\n"
						     "<input type=\"submit\" value=\"" << tr("Submit") << "\">\r\n"
						     "</form>\r\n<br>\r\n";
						delete[] signature;
					}
					else
						s << "<b>" << tr("ERROR") << "</b>:&nbsp;" << tr("Domain can't end with .b32.i2p") << "\r\n<br>\r\n<br>\r\n";
				}
				else
					s << "<b>" << tr("ERROR") << "</b>:&nbsp;" << tr("Domain must end with .i2p") << "\r\n<br>\r\n<br>\r\n";
			}
			else
				s << "<b>" << tr("ERROR") << "</b>:&nbsp;" << tr("Such destination is not found") << "\r\n<br>\r\n<br>\r\n";

			s << "<a href=\"" << webroot << "?page=local_destination&b32=" << HtmlEscape (b32) << "\">" << tr("Return to destination page") << "</a>\r\n";
			return;
		}
		else if (cmd == HTTP_COMMAND_SETLANGUAGE)
		{
			std::string lang = params["lang"];
			std::string currLang = i2p::client::context.GetLanguage ()->GetLanguage();

			if (currLang.compare(lang) != 0)
				i2p::i18n::SetLanguage(lang);
		}
		else if (cmd == HTTP_COMMAND_RELOAD_CSS)
		{
			std::string theme; i2p::config::GetOption("http.theme", theme);

			if (theme != "light" && theme != "dark" && theme != "system" && theme != "black" && theme != "white") LoadExtCSS(theme);
			else LoadExtCSS();
		}
		else if (cmd == HTTP_COMMAND_RESEED)
		{
			if (!i2p::data::netdb.RequestReseed ())
			{
				s << "<div class=\"notice notice-err\"><strong>" << tr("ERROR") << ":</strong> A reseed is already in progress.</div>\r\n";
				s << "<a class=\"btn\" href=\"" << webroot << "?page=commands\">" << tr("Back to commands list") << "</a>\r\n";
				return;
			}
		}
		else if (cmd == HTTP_COMMAND_CLEAR_LOGS)
		{
			i2p::log::Logger ().ClearRecentLogs ();
			redirect = "1; url=" + webroot + "?page=" + HTTP_PAGE_LOGS;
		}
		else if (cmd == HTTP_COMMAND_RESET_SETTINGS)
		{
			if (!ResetWebconsoleOverrides ())
			{
				s << "<div class=\"notice notice-err\"><strong>" << tr("ERROR") << ":</strong> Failed to remove saved overrides file.</div>\r\n";
				s << "<a class=\"btn\" href=\"" << webroot << "?page=commands\">" << tr("Back to commands list") << "</a>\r\n";
				return;
			}
		}
		else if (cmd == HTTP_COMMAND_SAVE_SETTINGS)
		{
			std::string validationErr;
			try
			{
				if (params.count ("bandwidth") && !params["bandwidth"].empty ())
				{
					int bw = std::stoi (params["bandwidth"]);
					if (bw < 12 || bw > 1000000) validationErr = "Bandwidth must be between 12 and 1000000 KB/s.";
					else i2p::context.SetBandwidth (bw);
				}
				if (validationErr.empty () && params.count ("share") && !params["share"].empty ())
				{
					int sh = std::stoi (params["share"]);
					if (sh < 0 || sh > 100) validationErr = "Share ratio must be between 0 and 100%.";
					else i2p::context.SetShareRatio (sh);
				}
				if (validationErr.empty () && params.count ("accept_transit"))
				{
					i2p::context.SetAcceptsTunnels (params["accept_transit"] == "1");
				}
				if (validationErr.empty () && params.count ("limit") && !params["limit"].empty ())
				{
					uint32_t lim = std::stoul (params["limit"]);
					if (lim < 2 || lim > TRANSIT_TUNNELS_LIMIT)
						validationErr = "Transit tunnels limit out of range.";
					else
						i2p::tunnel::tunnels.SetMaxNumTransitTunnels (lim);
				}
				if (validationErr.empty () && params.count ("floodfill"))
				{
					i2p::context.SetFloodfill (params["floodfill"] == "1");
				}
				if (validationErr.empty () && params.count ("loglevel") && !params["loglevel"].empty ())
				{
					SetLogLevel (params["loglevel"]);
				}
				if (validationErr.empty () && params.count ("theme") && !params["theme"].empty ())
				{
					const auto& th = params["theme"];
					if (th == "system" || th == "dark" || th == "light" || th == "black" || th == "white")
						i2p::config::SetOption ("http.theme", th);
				}
				if (validationErr.empty () && params.count ("lang") && !params["lang"].empty ())
				{
					const auto& lang = params["lang"];
					if (i2p::i18n::languages.find (lang) != i2p::i18n::languages.end ())
					{
						std::string currLang = i2p::client::context.GetLanguage ()->GetLanguage ();
						if (currLang != lang) i2p::i18n::SetLanguage (lang);
					}
				}
				if (validationErr.empty () && params.count ("show_total_tcsr"))
				{
					bool show = (params["show_total_tcsr"] == "1");
					i2p::config::SetOption ("http.showTotalTCSR", show);
				}
				if (validationErr.empty () && params.count ("refresh") && !params["refresh"].empty ())
				{
					int r = std::stoi (params["refresh"]);
					if (r == 0 || r == 5 || r == 10 || r == 30)
						g_RefreshInterval.store (r);
				}
			}
			catch (const std::exception&)
			{
				validationErr = "One or more numeric fields contained an invalid value.";
			}

			if (!validationErr.empty ())
			{
				res.code = 400;
				s << "<div class=\"notice notice-err\"><strong>" << tr("ERROR") << ":</strong> " << HtmlEscape (validationErr) << "</div>\r\n";
				s << "<a class=\"btn\" href=\"" << webroot << "?page=commands\">" << tr("Back to commands list") << "</a>\r\n";
				return;
			}

			bool persist = (params.count ("persist") && params["persist"] == "1");
			bool savedOk = true;
			if (persist)
				savedOk = SaveWebconsoleOverrides ();

			s << "<section class=\"card\"><div class=\"notice " << (savedOk ? "notice-ok" : "notice-err") << "\"><strong>"
			  << tr("SUCCESS") << ":</strong> Settings applied live"
			  << (persist ? (savedOk ? " and saved to webconsole.conf." : ", but saving webconsole.conf failed (check datadir permissions).") : " (runtime only, not persisted).")
			  << "</div>\r\n"
			  << "<a class=\"btn btn-primary\" href=\"" << webroot << "?page=commands\">Back to settings</a> "
			  << "<a class=\"btn\" href=\"" << webroot << "\">Dashboard</a></section>\r\n";
			res.add_header("Refresh", redirect.c_str());
			return;
		}
		else if (cmd == HTTP_COMMAND_ADDRESSBOOK_ADD_SUBSCRIPTION || cmd == HTTP_COMMAND_ADDRESSBOOK_REMOVE_SUBSCRIPTION ||
			cmd == HTTP_COMMAND_ADDRESSBOOK_FETCH_SUBSCRIPTION)
		{
			auto& book = i2p::client::context.GetAddressBook ();
			std::string url = params["url"];
			boost::algorithm::trim (url);
			std::string err, message;
			if (cmd == HTTP_COMMAND_ADDRESSBOOK_ADD_SUBSCRIPTION)
			{
				err = book.AddSubscription (url);
				message = "Subscription added";
			}
			else if (cmd == HTTP_COMMAND_ADDRESSBOOK_REMOVE_SUBSCRIPTION)
			{
				err = book.RemoveSubscription (url);
				message = "Subscription removed";
			}
			else
			{
				err = book.FetchSubscription (url);
				message = "Download started, the result appears in the subscriptions list when it is finished";
			}
			std::string back = webroot + "?page=" + HTTP_PAGE_ADDRESSBOOK + "&view=subs";
			if (!err.empty ())
			{
				res.code = 400;
				s << "<section class=\"card\"><div class=\"notice notice-err\"><strong>" << tr("ERROR") << ":</strong> " << HtmlEscape (err) << "</div>\r\n"
				  << "<a class=\"btn btn-primary\" href=\"" << HtmlEscape (back) << "\">Back to subscriptions</a></section>\r\n";
				return;
			}
			s << "<section class=\"card\"><div class=\"notice notice-ok\"><strong>" << tr("SUCCESS") << ":</strong> " << HtmlEscape (message) << "</div>\r\n"
			  << "<a class=\"btn btn-primary\" href=\"" << HtmlEscape (back) << "\">Back to subscriptions</a>\r\n"
			  << "<p class=\"field-hint\">" << tr("You will be redirected in %d seconds", COMMAND_REDIRECT_TIMEOUT) << "</p></section>\r\n";
			redirect = std::to_string (COMMAND_REDIRECT_TIMEOUT) + "; url=" + back;
			res.add_header ("Refresh", redirect.c_str ());
			return;
		}
		else
		{
			res.code = 400;
			ShowError(s, std::string (tr("Unknown command")) + ": " + HtmlEscape (cmd));
			return;
		}

		s << "<section class=\"card\"><div class=\"notice notice-ok\"><strong>" << tr("SUCCESS") << ":</strong>&nbsp;" << tr("Command accepted") << "</div>\r\n";
		s << "<a class=\"btn btn-primary\" href=\"" << webroot << "?page=commands\">" << tr("Back to commands list") << "</a> ";
		s << "<a class=\"btn\" href=\"" << webroot << "\">" << tr("Main page") << "</a>\r\n";
		s << "<p class=\"field-hint\">" << tr("You will be redirected in %d seconds", COMMAND_REDIRECT_TIMEOUT) << "</p></section>";
		res.add_header("Refresh", redirect.c_str());
	}

	void HTTPConnection::SendReply (HTTPRes&& reply, std::string_view content, std::string_view contentType)
	{
		// strict CSP: scripts and styles only from console.js/console.css, no inline code,
		// no HTML string sinks (Trusted Types), no framing, no foreign form targets except reg.i2p registration
		reply.add_header("Content-Security-Policy", std::string (
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
			"form-action 'self'") + (m_FormAction.empty () ? "" : " " + m_FormAction) + "; frame-ancestors 'none'; base-uri 'none'; "
			"require-trusted-types-for 'script'; trusted-types 'none'");
		reply.add_header("X-Frame-Options", "DENY");
		reply.add_header("X-Content-Type-Options", "nosniff");
		reply.add_header("Referrer-Policy", "no-referrer");
		reply.add_header("Cross-Origin-Opener-Policy", "same-origin");
		reply.add_header("Cross-Origin-Resource-Policy", "same-origin");
		reply.add_header("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
			"magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()");
		reply.add_header("Cache-Control", "no-store");
		reply.add_header("Connection", "close");
		reply.add_header("Content-Type", std::string (contentType));
		reply.add_header("Content-Length", std::to_string (content.size ()));
		reply.body = content;

		m_SendBuffer = reply.to_string();
		boost::asio::async_write (*m_Socket, boost::asio::buffer(m_SendBuffer), boost::asio::transfer_all (),
			std::bind (&HTTPConnection::Terminate, shared_from_this (), std::placeholders::_1));
	}

	HTTPServer::HTTPServer (const std::string& address, int port):
		m_IsRunning (false), m_Thread (nullptr), m_Work (m_Service.get_executor ()),
		m_Acceptor (m_Service, boost::asio::ip::tcp::endpoint (boost::asio::ip::make_address(address), port)),
		m_MetricsTimer (m_Service),
		m_Hostname(address)
	{
	}

	HTTPServer::~HTTPServer ()
	{
		Stop ();
	}

	void HTTPServer::Start ()
	{
		LoadWebconsoleOverrides ();

		bool needAuth;    i2p::config::GetOption("http.auth", needAuth);
		std::string user; i2p::config::GetOption("http.user", user);
		std::string pass; i2p::config::GetOption("http.pass", pass);
		/* generate pass if needed */
		if (needAuth && pass == "") {
			uint8_t random[16];
			char alnum[] = "0123456789"
				"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
				"abcdefghijklmnopqrstuvwxyz";
			pass.resize(sizeof(random));
			RAND_bytes(random, sizeof(random));
			for (size_t i = 0; i < sizeof(random); i++) {
				pass[i] = alnum[random[i] % (sizeof(alnum) - 1)];
			}
			i2p::config::SetOption("http.pass", pass);
			// never put the password into the log (journald, console log page): write it to a private file
			auto passFile = i2p::fs::DataDirPath ("webconsole.pass");
			bool written = false;
#ifndef _WIN32
			int fd = open (passFile.c_str (), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
			if (fd >= 0)
			{
				std::string line = user + ":" + pass + "\n";
				written = fchmod (fd, 0600) == 0 && write (fd, line.data (), line.size ()) == (ssize_t)line.size ();
				close (fd);
			}
#else
			std::ofstream f (passFile, std::ios::out | std::ios::trunc);
			if (f) { f << user << ":" << pass << "\n"; written = (bool)f; }
#endif
			if (written)
				LogPrint(eLogWarning, "HTTPServer: http.pass is empty, generated web console credentials written to ", passFile.string ());
			else
				LogPrint(eLogError, "HTTPServer: Could not write ", passFile.string (), ", generated web console password: ", pass);
		}

		RecordMetricsSample ();
		m_IsRunning = true;
		m_Thread.reset (new std::thread (std::bind (&HTTPServer::Run, this)));
		m_Acceptor.listen ();
		Accept ();
		ScheduleMetricsSample ();

		LoadExtCSS();
	}

	void HTTPServer::ScheduleMetricsSample ()
	{
		m_MetricsTimer.expires_after (std::chrono::seconds (10));
		m_MetricsTimer.async_wait ([this](const boost::system::error_code& ec)
		{
			if (!ec && m_IsRunning)
			{
				RecordMetricsSample ();
				ScheduleMetricsSample ();
			}
		});
	}

	void HTTPServer::Stop ()
	{
		m_IsRunning = false;

		boost::system::error_code ec;
		m_MetricsTimer.cancel ();
		m_Acceptor.cancel(ec);
		if (ec)
			LogPrint (eLogDebug, "HTTPServer: Error while cancelling operations on acceptor: ", ec.message ());
		m_Acceptor.close();

		m_Service.stop ();
		if (m_Thread)
		{
			m_Thread->join ();
			m_Thread = nullptr;
		}
	}

	void HTTPServer::Run ()
	{
		i2p::util::SetThreadName("Webconsole");

		while (m_IsRunning)
		{
			try
			{
				m_Service.run ();
			}
			catch (std::exception& ex)
			{
				LogPrint (eLogError, "HTTPServer: Runtime exception: ", ex.what ());
			}
		}
	}

	void HTTPServer::Accept ()
	{
		auto newSocket = std::make_shared<boost::asio::ip::tcp::socket> (m_Service);
		m_Acceptor.async_accept (*newSocket, std::bind (&HTTPServer::HandleAccept, this,
			std::placeholders::_1, newSocket));
	}

	void HTTPServer::HandleAccept(const boost::system::error_code& ecode,
		std::shared_ptr<boost::asio::ip::tcp::socket> newSocket)
	{
		if (!ecode)
			CreateConnection(newSocket);
		else
		{
			if (newSocket) newSocket->close();
			LogPrint(eLogError, "HTTP Server: Error handling accept: ", ecode.message());
		}
		if (m_IsRunning)
			Accept ();
	}

	void HTTPServer::CreateConnection(std::shared_ptr<boost::asio::ip::tcp::socket> newSocket)
	{
		auto conn = std::make_shared<HTTPConnection> (m_Hostname, newSocket);
		conn->Receive ();
	}
} // http
} // i2p
