/*
* Copyright (c) 2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef NO_TORRENTS

#include <boost/version.hpp>
#if (BOOST_VERSION >= 108100) // boost::json since 1.75, boost::url since 1.81
#include <boost/json.hpp>
#include <boost/url.hpp>
#include <boost/url/encode.hpp>
#include <boost/url/grammar/alnum_chars.hpp>
#define JSON_SUPPORTED
#endif
#include <boost/algorithm/hex.hpp>
#include <boost/algorithm/string.hpp>
#include <vector>
#include <array>
#include <numeric>
#include <algorithm>
#include <atomic>
#include <functional>
#include <filesystem>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include "Base.h"
#include "Log.h"
#include "Config.h"
#include "HTTP.h"
#include "Timestamp.h"
#include "Torrents.h"
#include "TorrentsTunnel.h"
#include "TorrentsRPC.h"

namespace i2p
{
namespace torrents
{
#ifdef JSON_SUPPORTED

	class JSONRPCHandler
	{
		public:

			JSONRPCHandler (std::shared_ptr<TorrentsTunnel> tunnel): m_Tunnel (tunnel) {};

			std::string HandleRequest (std::string_view request);

		private:

			std::string SuccessResponse (int64_t tag, boost::json::object&& arguments);
			std::string ErrorResponse (int64_t tag, std::string_view message);
			static int64_t GetTag (boost::json::object& jsonRequest);
			static std::vector<int> GetTorrentIds (boost::json::object& arguments);
			boost::json::value GetFieldValue (std::string_view field, std::shared_ptr<Torrent> torrent) const;
			boost::json::object GetTorrentObject (std::shared_ptr<Torrent> torrent, int id, const boost::json::array& fields) const;
			boost::json::array GetTorrentTableRow (std::shared_ptr<Torrent> torrent,int id, const boost::json::array& fields, boost::json::array& header) const;
			static boost::json::array GetPeers (std::shared_ptr<Torrent> torrent);
			boost::json::array GetTrackers (std::shared_ptr<Torrent> torrent) const;
			boost::json::array GetTrackerStats (std::shared_ptr<Torrent> torrent) const;
			boost::json::array GetFiles (std::shared_ptr<Torrent> torrent) const;
			static boost::json::array GetFileStats (std::shared_ptr<Torrent> torrent);
			static std::string RecognizeClientByPeerID (const PeerConnection::PeerID& peerID);

			std::string HandleTorrentAdd (boost::json::object&& jsonRequest);
			std::string HandleTorrentRemove (boost::json::object&& jsonRequest);
			std::string HandleTorrentGet (boost::json::object&& jsonRequest);
			std::string HandleTorrentStop (boost::json::object&& jsonRequest);
			std::string HandleTorrentStart (boost::json::object&& jsonRequest);
			std::string HandleTorrentVerify (boost::json::object&& jsonRequest);
			std::string HandleSessionGet (boost::json::object&& jsonRequest); // for transmission-rpc library
			std::string HandleSessionSet (boost::json::object&& jsonRequest);
			std::string HandleSessionStats (boost::json::object&& jsonRequest);
			std::string HandleTorrentSet (boost::json::object&& jsonRequest);
			std::string HandleTorrentReannounce (boost::json::object&& jsonRequest);
			std::string HandleDHTStats (boost::json::object&& jsonRequest);

		private:

			std::shared_ptr<TorrentsTunnel> m_Tunnel;
	};

	std::string JSONRPCHandler::SuccessResponse (int64_t tag, boost::json::object&& arguments)
	{
		boost::json::object response;
		response["result"] = "success";
		response["arguments"] = arguments;
		if (tag) response["tag"] = tag;
		return boost::json::serialize(response);
	}

	std::string JSONRPCHandler::ErrorResponse (int64_t tag, std::string_view message)
	{
		boost::json::object response, arguments;
		if (tag) response["tag"] = tag;
		response["arguments"] = arguments;
		response["result"] = message;
		return boost::json::serialize(response);
	}

	int64_t JSONRPCHandler::GetTag (boost::json::object& jsonRequest)
	{
		if (jsonRequest.contains ("tag"))
			return jsonRequest.at ("tag").as_int64 ();
		return 0;
	}

	std::vector<int> JSONRPCHandler::GetTorrentIds (boost::json::object& arguments)
	{
		std::vector<int> torrentIds;
		if (arguments.contains ("ids"))
		{
			auto ids = arguments.at ("ids");
			if (ids.is_array ())
				for (const auto& it: ids.as_array ())
					torrentIds.push_back (it.as_int64 ());
			else
				torrentIds.push_back (ids.as_int64 ());
		}
		return torrentIds;
	}

	std::string JSONRPCHandler::HandleRequest (std::string_view request)
	{
		const static std::map<std::string_view, std::string (JSONRPCHandler::*)(boost::json::object&& jsonRequest)> methods =
		{
			{ "torrent-add", &JSONRPCHandler::HandleTorrentAdd },
			{ "torrent-remove", &JSONRPCHandler::HandleTorrentRemove },
			{ "torrent-get", &JSONRPCHandler::HandleTorrentGet },
			{ "torrent-stop", &JSONRPCHandler::HandleTorrentStop },
			{ "torrent-start", &JSONRPCHandler::HandleTorrentStart },
			{ "torrent-verify", &JSONRPCHandler::HandleTorrentVerify },
			{ "session-get", &JSONRPCHandler::HandleSessionGet },
			{ "session-set", &JSONRPCHandler::HandleSessionSet },
			{ "session-stats", &JSONRPCHandler::HandleSessionStats },
			{ "torrent-set", &JSONRPCHandler::HandleTorrentSet },
			{ "torrent-reannounce", &JSONRPCHandler::HandleTorrentReannounce },
			{ "dht-stats", &JSONRPCHandler::HandleDHTStats }
		};

		try
		{
			auto jsonRequest = boost::json::parse (request).as_object ();
			auto method = jsonRequest.at ("method").as_string ();
			auto it = methods.find (method);
			if (it == methods.end ())
			{
				LogPrint (eLogInfo, "TorrentsRPC: Method not found ", method);
				return ErrorResponse (GetTag (jsonRequest), "Method not found");
			}
			return (this->*(it->second))(std::move (jsonRequest));
		}
		catch (const std::exception& ex)
		{
			LogPrint (eLogInfo, "TorrentsRPC: Failed to parse JSON: ", ex.what ());
			return ErrorResponse (0, "Parse error");
		}
		return "";
	}

	std::string JSONRPCHandler::HandleSessionGet (boost::json::object&& jsonRequest)
	{
		boost::json::object units;
		units["memory-bytes"] = 1024;
		units["memory-units"] = boost::json::array{ "KiB", "MiB", "GiB", "TiB"};
		units["size-bytes"] = 1000;
		units["size-units"] = boost::json::array{ "kB", "MB", "GB", "TB" };
		units["speed-bytes"] = 1000;
		units["speed-units"] = boost::json::array{ "kB/s", "MB/s", "GB/s", "TB/s" };

		boost::json::object response;
		response["alt-speed-down"] = 50;
		response["alt-speed-enabled"] = false;
		response["alt-speed-time-begin"] = 540;
		response["alt-speed-time-day"] = 127;
		response["alt-speed-time-enabled"] = false;
		response["alt-speed-time-end"] = 1020;
		response["alt-speed-up"] = 50;
		response["anti-brute-force-enabled"] = false;
		response["anti-brute-force-threshold"] = 100;
		response["blocklist-enabled"] = false;
		response["blocklist-size"] = 0;
		response["blocklist-url"] = "";
		response["cache-size-mb"] = 4;
		response["config-dir"] = i2p::fs::GetUTF8DataDir(); // TODO:
		response["default-trackers"] = "";

		response["dht-enabled"] = m_Tunnel->SupportsDHT ();
		response["download-dir"] = m_Tunnel->GetTorrentsDir ().string ();
		std::error_code spaceEc;
		auto spaceInfo = std::filesystem::space (m_Tunnel->GetTorrentsDir (), spaceEc);
		response["download-dir-free-space"] = spaceEc ? static_cast<int64_t>(-1) : static_cast<int64_t>(spaceInfo.available);
		response["download-queue-enabled"] = true; // TODO:
		response["download-queue-size"] = 5; // TODO:
		response["encryption"] = "required";
		response["idle-seeding-limit"] = 30;
		response["idle-seeding-limit-enabled"] = false;
		response["incomplete-dir"] = m_Tunnel->GetTorrentsDir ().string ();
		response["incomplete-dir-enabled"] = false;
		response["lpd-enabled"] = false;
		response["peer-limit-global"] = 200; // TODO:
		response["peer-limit-per-torrent"] = 50; // TODO:
		response["peer-port"] = 6881;
		response["peer-port-random-on-start"] = false;
		response["pex-enabled"] = true;
		response["port-forwarding-enabled"] = false;
		response["queue-stalled-enabled"] = false;
		response["queue-stalled-minutes"] = 30;
		response["rename-partial-files"] = true;
		response["rpc-version"] = 17;
		response["rpc-version-minimum"] = 14;
		response["rpc-version-semver"] = "5.3.0";
		response["script-torrent-added-enabled"] = false;
		response["script-torrent-added-filename"] = "";
		response["script-torrent-done-enabled"] = false;
		response["script-torrent-done-filename"] = "";
		response["script-torrent-done-seeding-enabled"] = false;
		response["script-torrent-done-seeding-filename"] = "";
		response["seed-queue-enabled"] = false; // TODO:
		response["seed-queue-size"] = 10; // TODO:
		response["seedRatioLimit"] = 2;
		response["seedRatioLimited"] = false;
		response["speed-limit-down"] = 100;
		response["speed-limit-down-enabled"] = false;
		response["speed-limit-up"] = 100;
		response["speed-limit-up-enabled"] = false;
		response["start-added-torrents"] = true;
		response["tcp-enabled"] = true;
		response["trash-original-torrent-files"] = false;
		response["units"] = units;
		response["utp-enabled"] = true;
		response["version"] = "4.0.0 (280ace12f8)";
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleSessionSet (boost::json::object&& jsonRequest)
	{
		boost::json::object response; // always empty
		auto arguments = jsonRequest.at ("arguments").as_object ();
		if (arguments.contains ("dht-enabled"))
		{
			auto dhtEnabled = arguments.at ("dht-enabled").as_bool ();
			if (dhtEnabled)
				m_Tunnel->StartDHT ();
			else
				m_Tunnel->StopDHT ();
		}
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleTorrentAdd (boost::json::object&& jsonRequest)
	{
		auto arguments = jsonRequest.at ("arguments").as_object ();
		std::shared_ptr<Torrent> torrent; int id = 0;
		if (arguments.contains ("metainfo"))
		{
			auto b64torrent = arguments.at ("metainfo").as_string ();
			if (b64torrent.size () % 4) // base64 must be multiple of 4
				return ErrorResponse (GetTag (jsonRequest), "invalid or corrupt torrent file");
			std::string torrentFileContent;
			torrentFileContent.resize (boost::beast::detail::base64::decoded_size (b64torrent.size ()));
			auto decoded = boost::beast::detail::base64::decode (torrentFileContent.data (), b64torrent.data (), b64torrent.size ());
			torrentFileContent.resize (decoded.first);
			std::tie (torrent, id) = m_Tunnel->AddTorrent (torrentFileContent);
		}
		else if (arguments.contains ("filename"))
		{
			auto filename = arguments.at ("filename").as_string ();
			Torrent::InfoHash infoHash;
			bool isInfoHash = false;
			if (filename.size () == 2*infoHash.size ()) // 40 chars
			{
				isInfoHash = true;
				try
				{
					boost::algorithm::unhex (filename.begin(), filename.end(), infoHash.begin());
					isInfoHash = true;
				}
				catch (const boost::algorithm::non_hex_input& ex)
				{
					isInfoHash = false;
				}
			}
			if (isInfoHash)
				std::tie (torrent, id) = m_Tunnel->AddInfoHash (infoHash);
			else
				std::tie (torrent, id) = m_Tunnel->AddMagnet (filename);
		}
		if (torrent)
		{
			boost::json::object response, torrentInfo;
			std::string hexHash;
			boost::algorithm::hex (torrent->GetInfoHash ().begin(), torrent->GetInfoHash ().end(), std::back_inserter(hexHash));
			torrentInfo["id"] = id;
			torrentInfo["hashString"] = hexHash;
			torrentInfo["name"] = torrent->GetName ();
			if (id)
			{
				response["torrent-added"] = torrentInfo;
				LogPrint (eLogDebug, "TorrentsRPC: torrent added ", torrentInfo["name"].as_string ());
			}
			else
			{
				response["torrent-duplicate"] = torrentInfo;
				LogPrint (eLogWarning, "TorrentsRPC: duplicate torrent ", torrentInfo["name"].as_string ());
			}
			return SuccessResponse (GetTag (jsonRequest), std::move (response));
		}
		else
			return ErrorResponse (GetTag (jsonRequest), "invalid or corrupt torrent file");
	}

	std::string JSONRPCHandler::HandleTorrentRemove (boost::json::object&& jsonRequest)
	{
		auto arguments = jsonRequest.at ("arguments").as_object ();
		bool deleteFiles = false;
		if (arguments.contains ("delete-local-data"))
			deleteFiles = arguments.at ("delete-local-data").as_bool ();
		auto torrentIds = GetTorrentIds (arguments);
		if (!torrentIds.empty ())
			for (auto id: torrentIds)
				m_Tunnel->RemoveTorrent (id, deleteFiles);
 		else
			m_Tunnel->RemoveAllTorrents (deleteFiles);
		boost::json::object response; // always empty
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleTorrentReannounce (boost::json::object&& jsonRequest)
	{
		auto arguments = jsonRequest.at ("arguments").as_object ();
		auto torrentIds = GetTorrentIds (arguments);
		if (!torrentIds.empty ())
			for (auto id: torrentIds)
				m_Tunnel->ReannounceTorrent (id);
		else
			m_Tunnel->ReannounceAllTorrents ();
		boost::json::object response; // always empty
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleTorrentGet (boost::json::object&& jsonRequest)
	{
		auto arguments = jsonRequest.at ("arguments").as_object ();
		std::vector<int> torrentIds;
		bool torrentsRequested = arguments.contains ("ids");
		if (torrentsRequested)
		{
			auto ids = arguments.at ("ids");
			if (ids.is_array ())
				for (const auto& it: ids.as_array ())
					torrentIds.push_back (it.as_int64 ());
			else if (ids.is_int64 ())
				torrentIds.push_back (ids.as_int64 ());
			else
				torrentIds = m_Tunnel->GetTorrentIDs ();
		}
		else
			torrentIds = m_Tunnel->GetTorrentIDs ();
		auto fields = arguments.at ("fields").as_array ();
		bool isTable = false;
		if (arguments.contains ("format"))
			isTable = arguments.at ("format").as_string () == "table";

		boost::json::object response;
		boost::json::array torrents, header;
		for (auto id: torrentIds)
		{
			auto torrent = m_Tunnel->FindTorrentByID (id);
			if (torrent)
			{
				if (isTable)
				{
					bool isFirst = header.empty ();
					boost::json::array t;
					boost::asio::post (m_Tunnel->GetService (),
						boost::asio::use_future ([this, torrent, id, fields, &header, &t]()
						{
							t = GetTorrentTableRow (torrent, id, fields, header);
						})).wait ();
					if (isFirst)
						torrents.push_back (header); // add header once
					torrents.push_back (t);
				}
				else
				{
					boost::json::object t;
					boost::asio::post (m_Tunnel->GetService (),
						boost::asio::use_future ([this, torrent, id, fields, &t]()
						{
							t = GetTorrentObject (torrent, id, fields);
						})).wait ();
					torrents.push_back (t);
				}
			}
		}
		if (isTable && header.empty ()) torrents.push_back (fields);
		response["torrents"] = torrents;
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	boost::json::object JSONRPCHandler::GetTorrentObject (std::shared_ptr<Torrent> torrent,
		int id, const boost::json::array& fields) const
	{
		boost::json::object t;
		t["id"] = id;
		for (const auto& field: fields)
		{
			auto fieldValue = GetFieldValue (field.as_string (), torrent);
			if (!fieldValue.is_null ())
				t[field.as_string ()] = fieldValue;
		}
		return t;
	}

	boost::json::array JSONRPCHandler::GetTorrentTableRow (std::shared_ptr<Torrent> torrent,
		int id, const boost::json::array& fields, boost::json::array& header) const
	{
		bool fillHeader = header.empty ();
		boost::json::array row;
		if (fillHeader)
			header.push_back ("id");
		row.push_back (id);
		for (const auto& field: fields)
		{
			auto fieldValue = GetFieldValue (field.as_string (), torrent);
			if (!fieldValue.is_null ())
			{
				if (fillHeader)
					header.push_back (field);
				row.push_back (fieldValue);
			}
		}
		return row;
	}

	boost::json::value JSONRPCHandler::GetFieldValue (std::string_view field, std::shared_ptr<Torrent> torrent) const
	{
		const static std::map<std::string_view, std::function<boost::json::value (std::shared_ptr<Torrent>)> > fields =
		{
			{ "name", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetName ()); } },
			{ "status", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetStatus ()); } },
			{ "isFinished", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->IsComplete ()); } },
			{ "sizeWhenDone", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetLength ()); } },
			{ "leftUntilDone", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetLeft ()); } },
			{ "rateDownload", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetDownloadRate ()); } },
			{ "rateUpload", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetUploadRate ()); } },
			{ "peersGettingFromUs", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetNumUploadingToPeers ()); } },
			{ "peersSendingToUs", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetNumDownloadingFromPeers ()); } },
			{ "pieceCount", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetNumPieces ()); } },
			{ "pieceSize", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetPieceLength ()); } },
			{ "totalSize", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetLength ()); } },
			{ "percentDone", [](std::shared_ptr<Torrent> torrent)
				{
					 if (!torrent->GetLength ()) return boost::json::value (0.0);
					 return boost::json::value ((float)(torrent->GetLength () - torrent->GetLeft ())/(float)torrent->GetLength ());
				}
			},
			{ "hashString", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetInfoHash ().ToHexString ()); } },
			{ "magnetLink", [](std::shared_ptr<Torrent> torrent)
				{
					std::string magnet("magnet:?xt=urn:btih:");
					magnet += torrent->GetInfoHash ().ToHexString ();
					if (!torrent->GetName ().empty ())
					{
						magnet += "&dn=";
						boost::urls::encoding_opts opts;
						opts.space_as_plus = true;
						magnet += boost::urls::encode (torrent->GetName (), boost::urls::grammar::alnum_chars, opts);
					}
					if (!torrent->GetAnnounce ().empty ())
					{
						magnet += "&tr=";
						magnet += boost::urls::url (torrent->GetAnnounce ()).buffer ();
					}
					return boost::json::value(magnet);
				}
			},
			{ "pieces", [](std::shared_ptr<Torrent> torrent)
				{
					auto [bitfield, have] = torrent->CreateBitfield ();
					std::string b64pieces;
					b64pieces.resize (boost::beast::detail::base64::encoded_size (bitfield.size ()));
					boost::beast::detail::base64::encode (b64pieces.data (), bitfield.data (), bitfield.size ());
					return boost::json::value(b64pieces);
				}
			},
			{ "piecesAvailable", [](std::shared_ptr<Torrent> torrent)
				{
					auto availableBitfield = torrent->CreateAvailableBitfield ();
					std::string b64pieces;
					b64pieces.resize (boost::beast::detail::base64::encoded_size (availableBitfield.size ()));
					boost::beast::detail::base64::encode (b64pieces.data (),  availableBitfield.data (),  availableBitfield.size ());
					return boost::json::value(b64pieces);
				}
			},
			{ "wanted", [](std::shared_ptr<Torrent> torrent)
				{
					boost::json::array wanted;
					size_t numFiles = torrent->GetFiles ().size ();
					if (!numFiles) numFiles = 1;
					wanted.resize (numFiles);
					std::fill (wanted.begin(), wanted.end(), 1);
					return wanted;
				}
			},
			{ "priorities", [](std::shared_ptr<Torrent> torrent)
				{
					boost::json::array priorities;
					size_t numFiles = torrent->GetFiles ().size ();
					if (!numFiles) numFiles = 1;
					priorities.resize (numFiles);
					std::fill (priorities.begin(), priorities.end(), 0);
					return priorities;
				}
			},
			{ "error", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetError () ? 3 : 0); } }, // local error or no error
			{ "errorString", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetErrorStr ()); } },
			{ "eta", [](std::shared_ptr<Torrent> torrent)
				{
					auto downloadRate = torrent->GetDownloadRate ();
					return boost::json::value (downloadRate ? (int64_t)(torrent->GetLeft ()/downloadRate) : -2);
				}
			},
			{ "uploadRatio", [](std::shared_ptr<Torrent> torrent)
				{
					float ratio = torrent->GetDownloaded () ? ((float)torrent->GetUploaded ())/((float)torrent->GetDownloaded ()) : 1.0;
					return boost::json::value (ratio);
				}
			},
			{ "metadataPercentComplete", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetDowloadInfoProgress ()); } },
			{ "haveValid", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetLength () - torrent->GetLeft ()); } },
			{ "uploadedEver", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetUploaded ()); } },
			{ "downloadedEver", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetDownloaded ()); } },
			{ "errorString", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(""); } },
			{ "isStalled", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(false); } }, // TODO:
			{ "labels", [](std::shared_ptr<Torrent> torrent) { return boost::json::array(); } },
			{ "queuePosition", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(1); } },
			{ "recheckProgress", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetRecheckProgress ()); } },

			// follow the global settings
			// TR_RATIOLIMIT_GLOBAL = 0,
			// override the global settings, seeding until a certain ratio
			// TR_RATIOLIMIT_SINGLE = 1,
			// override the global settings, seeding regardless of ratio
			// TR_RATIOLIMIT_UNLIMITED = 2
			{ "seedRatioMode", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(0); } },
			{ "seedRatioLimit", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(0); } },

			{ "downloadDir", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(""); } }, // TODO: torrentsdir
			{ "webseedsSendingToUs", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(0); } }, // not webseeds in i2p yet
			{ "peers", &JSONRPCHandler::GetPeers },
			{ "peersConnected", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(torrent->GetConnections ().size ()); } },
			{ "fileStats", &JSONRPCHandler::GetFileStats },
			{ "comment", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(""); } }, // TODO: extract from "comment" dictionary key
			{ "creator", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(""); } } // TODO: extract from "created by" dictionary key
		};
		if (torrent)
		{
			if (field == "trackers")
				return GetTrackers (torrent);
			if (field == "trackerStats")
				return GetTrackerStats (torrent);
			if (field == "files")
				return GetFiles (torrent);
			auto it = fields.find (field);
			if (it != fields.end ())
				return it->second (torrent);
		}
		return boost::json::value ();
	}

	boost::json::array JSONRPCHandler::GetPeers (std::shared_ptr<Torrent> torrent)
	{
		boost::json::array peers;
		auto conns = torrent->GetConnections ();
		for (const auto& it: conns)
		{
			if (it->IsEstablished ())
			{
				boost::json::object peer;
				std::string flags;
				auto stream = it->GetStream ();
				bool isIncoming = stream ? stream->IsIncoming () : false;
				auto identHashStr = stream ? stream->GetRemoteIdentity ()->GetIdentHash ().ToBase64 () : "";
				peer["address"] = identHashStr.substr (0, 4);
				peer["port"] = TORRENT_PORT;
				peer["identHash"] = identHashStr;
				peer["clientName"] = it->GetRemoteName ().empty () ? RecognizeClientByPeerID (it->GetRemotePeerID ()) : it->GetRemoteName ();
				peer["isDownloadingFrom"] = it->IsDownloading ();
				peer["isUploadingTo"] = it->IsUploading ();
				peer["rateToClient"] = it->GetDownloadRate ();
				peer["rateToPeer"] = it->GetUploadRate ();
				peer["isIncoming"] = isIncoming;
				peer["clientIsChoked"] = it->IsChoked ();
				peer["peerIsChoked"] = it->IsRemoteChoked ();
				peer["clientIsInterested"] = it->IsInterested ();
				peer["peerIsInterested"] = it->IsRemoteInterested ();
				if (it->IsDownloading ())
					flags.push_back ('D');
				else if (it->IsInterested ())
					flags.push_back ('d');
				else if (!it->IsChoked ())
					flags.push_back ('K');
				if (it->IsUploading ())
					flags.push_back ('U');
				else if (it->IsRemoteInterested ())
					flags.push_back ('u');
				else if (!it->IsRemoteChoked ())
					flags.push_back ('?');
				switch (it->GetOrigin ())
				{
					case ePeerConnectionOriginIncoming: flags.push_back ('I'); break;
					case ePeerConnectionOriginPEX: flags.push_back ('X'); break;
					case ePeerConnectionOriginDHT: flags.push_back ('H'); break;
					default: ;
				};
				peer["flagStr"] = flags;
				const auto& remoteBitfield = it->GetRemoteBitfield ();
				peer["progress"] = remoteBitfield.size () ? ((float)remoteBitfield.count ())/((float)remoteBitfield.size ()) : 0.0;
				peers.push_back (peer);
			}
		}
		return peers;
	}

	boost::json::array JSONRPCHandler::GetTrackers (std::shared_ptr<Torrent> torrent) const
	{
		boost::json::array trackers;
		for (size_t i = 0; i < m_Tunnel->GetNumTrackers (); i++)
		{
			if (torrent->GetNextTrackerRequestTime (i))
			{
				boost::json::object tracker;
				tracker["id"] = i;
				tracker["announce"] = m_Tunnel->GetTrackerAnnounce (i);
				tracker["tier"] = 0;
				trackers.push_back (tracker);
			}
		}
		return trackers;
	}

	boost::json::array JSONRPCHandler::GetTrackerStats (std::shared_ptr<Torrent> torrent) const
	{
		boost::json::array trackers;
		auto ts = i2p::util::GetMonotonicMilliseconds ();
		auto tsSinceEpoch = i2p::util::GetMillisecondsSinceEpoch ();
		for (size_t i = 0; i < m_Tunnel->GetNumTrackers (); i++)
		{
			if (torrent->GetNextTrackerRequestTime (i))
			{
				boost::json::object tracker;
				tracker["id"] = i;
				tracker["announce"] = m_Tunnel->GetTrackerAnnounce (i);
				i2p::http::URL announceURL;
				announceURL.parse (m_Tunnel->GetTrackerAnnounce (i));
				tracker["host"]= announceURL.host;
				tracker["announceState"] = 1;
				tracker["scrapeState"] = 0;
				tracker["hasAnnounced"] = true; // TODO:
				tracker["hasScraped"] = false;
				tracker["isBackup"] = false;
				tracker["downloadCount"] = -1;
				tracker["tier"] = 0;
				tracker["seederCount"] = torrent->GetNumSeeders (i);
				tracker["leecherCount"] = torrent->GetNumLeechers (i);
				tracker["lastAnnouncePeerCount"] = torrent->GetNumPeers (i);
				auto trackerError = torrent->GetTrackerError (i);
				if (trackerError.empty ())
				{
					tracker["lastAnnounceResult"] = "Success";
					tracker["lastAnnounceSucceeded"] = true;
				}
				else
				{
					tracker["lastAnnounceResult"] = trackerError;
					tracker["lastAnnounceSucceeded"] = false;
				}
				tracker["lastAnnounceTimedOut"] = false; // TODO:
				auto nextRequestTime = torrent->GetNextTrackerRequestTime (i);
				tracker["nextAnnounceTime"] = ((nextRequestTime && nextRequestTime > ts ? nextRequestTime - ts : 0) + tsSinceEpoch)/1000;
				tracker["lastAnnounceTime"] = torrent->GetLastTrackerUpdateTime (i);
				tracker["lastAnnounceStartTime"] = torrent->GetLastTrackerUpdateTime (i); // TODO:
				tracker["lastScrapeTime"] = 0;
				tracker["lastScrapeStartTime"] = 0;
				tracker["nextScrapeTime"] = 0;
				tracker["lastScrapeResult"]= "";
				tracker["lastScrapeTimedOut"]= false;
				tracker["lastScrapeSucceeded"]= true;
				trackers.push_back (tracker);
			}
		}
		return trackers;
	}

	boost::json::array JSONRPCHandler::GetFiles (std::shared_ptr<Torrent> torrent) const
	{
		boost::json::array files;
		const auto& torrentFiles = torrent->GetFiles ();
		const auto& torrentsDir = m_Tunnel->GetTorrentsDir ();
		auto filesCompleted = torrent->GetFilesCompleted ();
		size_t ind = 0;
		for (const auto& it: torrentFiles)
		{
			if (!it->IsPadding ())
			{
				boost::json::object file;
				file["name"] = std::filesystem::relative (it->GetFullFilePath (), torrentsDir).string ();
				file["length"] = it->GetFileLength ();
				file["bytesCompleted"] = (ind < filesCompleted.size ()) ? filesCompleted[ind] : 0;
				files.push_back (file);
			}
			ind++;
		}
		return files;
	}

	boost::json::array JSONRPCHandler::GetFileStats (std::shared_ptr<Torrent> torrent)
	{
		boost::json::array files;
		auto filesCompleted = torrent->GetFilesCompleted ();
		for (auto it: filesCompleted)
		{
			boost::json::object file;
			file["bytesCompleted"] = it;
			file["priority"] = 0;
			file["wanted"] = true;
			files.push_back (file);
		}
		return files;
	}

	std::string JSONRPCHandler::RecognizeClientByPeerID (const PeerConnection::PeerID& peerID)
	{
		static constexpr std::array<uint8_t,12> i2psnark { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x03 };
		static const std::map<std::string_view, std::string_view> twoChars =
		{
			{ "qB", "qBittorrent" },
			{ "XD", "XD"},
			{ "BI", "BiglyBT" },
			{ "AZ", "Vuze" },
			{ "LT", "libtorrent" },
			{ "IO", "insulaocculta" },
			{ "KT", "KTorrent" },
			{ "ET", "EepTorrent" },
			{ "TR", "Transmission" },
			{ "DE", "Deluge" },
			{ "CV", "Clove" }
		};

		if (peerID.size () >= i2psnark.size () && !memcmp (peerID.data (), i2psnark.data (), i2psnark.size ()))
			return "I2PSnark";

		std::string_view peerIDStr ((const char *)peerID.data (), peerID.size ());
		if (peerIDStr.substr (0, 6) == "-I2PD-")
			return "i2pd";
		if (peerIDStr[0] == '-')
		{
			auto it = twoChars.find (peerIDStr.substr (1,2));
			if (it != twoChars.end ())
				return std::string (it->second);
		}
		else if (peerIDStr.substr (0, 3) == "TIX")
			return "Tixati";

		std::string unknown("Unknown (");
		for (auto ch: peerIDStr)
			unknown.push_back (std::isprint ((uint8_t)ch) ? ch : '?');
		unknown.push_back (')');
		return unknown;
	}

	std::string JSONRPCHandler::HandleTorrentStop (boost::json::object&& jsonRequest)
	{
		auto arguments = jsonRequest.at ("arguments").as_object ();
		auto torrentIds = GetTorrentIds (arguments);
		if (!torrentIds.empty ())
			for (auto id: torrentIds)
				m_Tunnel->StopTorrent (id);
 		else
			m_Tunnel->StopAllTorrents ();
		boost::json::object response; // always empty
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleTorrentStart (boost::json::object&& jsonRequest)
	{
		auto arguments = jsonRequest.at ("arguments").as_object ();
		auto torrentIds = GetTorrentIds (arguments);
		if (!torrentIds.empty ())
			for (auto id: torrentIds)
				m_Tunnel->StartTorrent (id);
		else
			m_Tunnel->StartAllTorrents ();
		boost::json::object response; // always empty
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleTorrentVerify (boost::json::object&& jsonRequest)
	{
		auto arguments = jsonRequest.at ("arguments").as_object ();
		auto torrentIds = GetTorrentIds (arguments);
		for (auto id: torrentIds)
			m_Tunnel->VerifyTorrent (id);
		boost::json::object response; // always empty
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleSessionStats (boost::json::object&& jsonRequest)
	{
		boost::json::object response, stats;
		auto torrents = m_Tunnel->GetTorrents ();
		size_t downloaded = 0, uploaded = 0;
		uint64_t downloadRate = 0, uploadRate = 0;
		int numStoppedTorrents = 0;
		for (auto it: torrents)
		{
			downloaded += it->GetDownloaded ();
			uploaded += it->GetUploaded ();
			downloadRate += it->GetDownloadRate ();
			uploadRate += it->GetUploadRate ();
			if (it->IsStopped ())
				numStoppedTorrents++;
		}
		stats["downloadedBytes"] = downloaded;
		stats["uploadedBytes"] = uploaded;
		stats["downloadSpeed"] = downloadRate;
		stats["uploadSpeed"] = uploadRate;
		stats["sessionCount"] = 1;
		stats["filesAdded"] = 0; // TODO:
		stats["secondsActive"] = 0; // TODO:
		response["torrentCount"] = torrents.size ();
		response["pausedTorrentCount"] = numStoppedTorrents;
		response["activeTorrentCount"] = torrents.size () - numStoppedTorrents;
		response["current-stats"] = stats;
		response["cumulative-stats"] = stats;
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleDHTStats (boost::json::object&& jsonRequest)
	{
		boost::json::object response;
		bool isDHTSupported = m_Tunnel->SupportsDHT ();
		response["supported"] = isDHTSupported;
		if (isDHTSupported)
		{
			bool torrentHashesRequested = false;
			if (jsonRequest.contains ("arguments"))
			{
				auto arguments = jsonRequest.at ("arguments").as_object ();
				if (arguments.contains ("fields"))
				{
					auto fields = arguments.at ("fields").as_array ();
					torrentHashesRequested = std::find (fields.begin(), fields.end(), "torrentHashes") != fields.end ();
				}
			}
			size_t numNodes = 0, numBuckets = 0, numTorrents = 0, numHeardFrom = 0, numFailedPeers = 0;
			std::list<Torrent::InfoHash> infoHashes;
			boost::asio::post (m_Tunnel->GetService (),
				boost::asio::use_future ([this, &numNodes, &numBuckets, &numTorrents,
					&numHeardFrom, &numFailedPeers, &infoHashes, torrentHashesRequested ]()
				{
					const auto& dht = m_Tunnel->GetDHT ();
					if (dht)
					{
						numNodes = dht->GetNumNodes ();
						numBuckets = dht->GetNumBuckets ();
						numTorrents = dht->GetNumTorrents ();
						numHeardFrom = dht->GetNumHeardFrom ();
						numFailedPeers = dht->GetNumFailedPeers ();
						if (torrentHashesRequested && numTorrents)
						{
							for (const auto& [infoHash, torrent]: dht->GetTorrents ())
								infoHashes.push_back (infoHash);
						}
					}
				})).wait ();
			response["numNodes"] = numNodes;
			response["numBuckets"] = numBuckets;
			response["numTorrents"] = numTorrents;
			response["numHeardFrom"] = numHeardFrom;
			response["numFailedPeers"] = numFailedPeers;
			if (torrentHashesRequested)
			{
				boost::json::array torrentHashes;
				for (auto it: infoHashes)
					torrentHashes.push_back (boost::json::value (it.ToHexString ()));
				response["torrentHashes"] = torrentHashes;
			}
		}
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

	std::string JSONRPCHandler::HandleTorrentSet (boost::json::object&& jsonRequest)
	{
		auto arguments = jsonRequest.at ("arguments").as_object ();
		if (arguments.contains ("trackerAdd"))
		{
			auto trackers = arguments.at ("trackerAdd").as_array ();
			for (auto it: trackers)
			{
				boost::asio::post (m_Tunnel->GetService (),
					boost::asio::use_future ([this, announce = it.as_string ()]()
					{
						m_Tunnel->AddTracker (announce, true);
					})).wait ();
			}
		}
		boost::json::object response; // always empty
		return SuccessResponse (GetTag (jsonRequest), std::move (response));
	}

#endif

	TorrentsRPCSession::TorrentsRPCSession (TorrentsRPCServer& server, boost::asio::ip::tcp::socket&& s):
		m_Server (server), m_Socket (std::move (s))
	{
		m_RequestParser.body_limit (i2p::data::Base64EncodingBufferSize (MAX_NUM_TORRENT_PIECES*SHA_DIGEST_LENGTH));
	}

	// DNS rebinding needs a DNS name the attacker controls; IP literals and localhost cannot be rebound.
	static bool IsRebindSafeHost (std::string_view host)
	{
		if (host.empty ()) return false;
		std::string_view name = host;
		if (name.front () == '[') // [IPv6]:port
		{
			auto end = name.find (']');
			if (end == std::string_view::npos) return false;
			name = name.substr (1, end - 1);
		}
		else
		{
			auto colon = name.rfind (':');
			if (colon != std::string_view::npos && name.find (':') == colon) // host:port (not bare IPv6)
				name = name.substr (0, colon);
		}
		if (name.empty ()) return false;
		std::string lower (name);
		boost::to_lower (lower);
		if (lower == "localhost" || lower.ends_with (".localhost")) return true;
		boost::system::error_code ec;
		boost::asio::ip::make_address (lower, ec);
		return !ec;
	}

	static constexpr std::string_view WEB_SESSION_COOKIE = "i2pd_trpc";
	static constexpr uint64_t WEB_SESSION_TTL = 24*3600; // browser-session cookie
	static constexpr uint64_t WEB_SESSION_PERSISTENT_TTL = 30*24*3600; // "keep me signed in"
	static constexpr size_t MAX_WEB_SESSIONS = 256;
	static constexpr int AUTH_MAX_FAILURES = 10;
	static constexpr uint64_t AUTH_FAILURE_WINDOW = 600;
	static constexpr uint64_t AUTH_LOCKOUT = 300;
	static constexpr size_t AUTH_MAX_TRACKED = 1024;

	// strict CSP for the web UI: only same-origin script/style files, no inline code, no HTML sinks
	static constexpr std::string_view WEB_CSP =
		"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
		"form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
		"require-trusted-types-for 'script'; trusted-types 'none'";

	template<typename Message>
	static void SetSecurityHeaders (Message& msg, bool isWeb)
	{
		msg.set ("X-Content-Type-Options", "nosniff");
		msg.set ("Referrer-Policy", "no-referrer");
		msg.set ("Cross-Origin-Resource-Policy", "same-origin");
		if (isWeb)
		{
			msg.set ("Content-Security-Policy", WEB_CSP);
			msg.set ("X-Frame-Options", "DENY");
			msg.set ("Cross-Origin-Opener-Policy", "same-origin");
			msg.set ("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
				"magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()");
		}
		else
			msg.set (boost::beast::http::field::cache_control, "no-store");
	}

	static std::string_view HeaderValue (const boost::beast::http::request<boost::beast::http::string_body>& req, std::string_view name)
	{
		auto it = req.find (boost::beast::string_view { name.data (), name.size () });
		if (it == req.end ()) return {};
		return { it->value ().data (), it->value ().size () };
	}

	// Fetch Metadata resource isolation: cross-site browser requests may only be top-level navigations.
	// Clients without these headers (Transmission tools, curl) are handled by the other checks.
	static bool IsAllowedByFetchMetadata (const boost::beast::http::request<boost::beast::http::string_body>& req)
	{
		auto site = HeaderValue (req, "Sec-Fetch-Site");
		if (site.empty () || site == "same-origin" || site == "none")
			return true;
		return req.method () == boost::beast::http::verb::get &&
			HeaderValue (req, "Sec-Fetch-Mode") == "navigate" && HeaderValue (req, "Sec-Fetch-Dest") == "document";
	}

	// false if a browser Origin header names another origin than the Host it talks to
	static bool IsSameOriginOrNoOrigin (const boost::beast::http::request<boost::beast::http::string_body>& req)
	{
		auto origin = HeaderValue (req, "Origin");
		if (origin.empty ()) return true;
		auto host = HeaderValue (req, "Host");
		return !host.empty () &&
			(origin == std::string ("http://") + std::string (host) ||
			 origin == std::string ("https://") + std::string (host));
	}

	static std::string HashSessionToken (std::string_view token)
	{
		uint8_t digest[32];
		SHA256 (reinterpret_cast<const uint8_t *>(token.data ()), token.size (), digest);
		std::string hex;
		boost::algorithm::hex_lower (digest, digest + 32, std::back_inserter (hex));
		return hex;
	}

	template<typename F>
	static void ForEachSessionCookie (std::string_view cookieHeader, F&& f)
	{
		while (!cookieHeader.empty ())
		{
			auto sep = cookieHeader.find (';');
			auto item = cookieHeader.substr (0, sep);
			while (!item.empty () && item.front () == ' ') item.remove_prefix (1);
			if (item.size () > WEB_SESSION_COOKIE.size () && item.starts_with (WEB_SESSION_COOKIE) && item[WEB_SESSION_COOKIE.size ()] == '=')
			{
				auto value = item.substr (WEB_SESSION_COOKIE.size () + 1);
				if (value.size () == 64) f (value);
			}
			if (sep == std::string_view::npos) break;
			cookieHeader.remove_prefix (sep + 1);
		}
	}

	std::string TorrentsRPCSession::GetClientAddress (const boost::beast::http::request<boost::beast::http::string_body>& req) const
	{
		boost::system::error_code ec;
		auto ep = m_Socket.remote_endpoint (ec);
		if (ec) return "unknown";
		std::string forwardedFor, trustedProxies;
		auto headers = req.equal_range ("X-Forwarded-For");
		for (auto it = headers.first; it != headers.second; ++it)
		{
			if (!forwardedFor.empty ()) forwardedFor += ',';
			forwardedFor.append (it->value ().data (), it->value ().size ());
		}
		i2p::config::GetOption ("http.trustedproxies", trustedProxies);
		return i2p::http::GetClientAddress (ep.address (), forwardedFor, trustedProxies);
	}

	void TorrentsRPCSession::ReceiveRequest ()
	{
		boost::beast::http::async_read (m_Socket, m_ReceiveBuffer, m_RequestParser,
			boost::beast::bind_front_handler (&TorrentsRPCSession::HandleRequest, shared_from_this()));
	}

	void TorrentsRPCSession::HandleRequest (const boost::system::error_code& ecode, size_t bytes_transferred)
	{
		if (!ecode)
		{
			const auto& request = m_RequestParser.get ();
			if (!IsAllowedByFetchMetadata (request))
			{
				LogPrint (eLogWarning, "TorrentsRPC: Rejected cross-site request (Sec-Fetch-Site: ", HeaderValue (request, "Sec-Fetch-Site"), ")");
				SendResponse (boost::beast::http::status::forbidden);
				return;
			}
			{
				static constexpr std::string_view sessionSuffix = "/session";
				std::string_view target { request.target ().data (), request.target ().size () };
				target = target.substr (0, target.find ('?'));
				if (target.size () > sessionSuffix.size () && target.ends_with (sessionSuffix))
				{
					HandleWebSession (request, target.substr (0, target.size () - sessionSuffix.size ()));
					return;
				}
			}
			switch (request.method())
			{
				case boost::beast::http::verb::post:
				{
#ifdef JSON_SUPPORTED
					auto path = request.target ();
					auto tunnel = m_Server.GetTunnel ( {path.data (), path.size ()}); // boost::beast::string_view to std::string_view
					if (tunnel)
					{
						std::string_view rpcPath { path.data (), path.size () };
						bool authRequired = m_Server.IsAuthRequired (rpcPath);
						auto client = GetClientAddress (request);
						auto authHeader = HeaderValue (request, "Authorization");
						bool fromWebUI = (HeaderValue (request, "X-Requested-With") == "i2pd-web");
						// the web UI authenticates with its HttpOnly session cookie; the custom header
						// can't be sent cross-origin without a CORS preflight, which is never granted
						bool authorized = fromWebUI && authHeader.empty () &&
							m_Server.CheckWebSession (tunnel, HeaderValue (request, "Cookie"));
						// lockout stops password guessing, who is signed in already may go on
						if (!authorized && authRequired && m_Server.GetAuthLockoutRemaining (client))
						{
							SendResponse (boost::beast::http::status::too_many_requests);
							return;
						}
						if (!authorized)
							authorized = m_Server.CheckAuth (rpcPath, authHeader);
						if (authRequired && !authHeader.empty ())
							m_Server.RecordAuthResult (client, authorized);
						if (!authorized)
						{
							SendUnauthorizedResponse (fromWebUI);
							return;
						}

						// Reject cross-origin browser requests (CSRF protection)
						if (!IsSameOriginOrNoOrigin (request))
						{
							LogPrint (eLogWarning, "TorrentsRPC: Rejected cross-origin POST from ", HeaderValue (request, "Origin"));
							SendResponse (boost::beast::http::status::forbidden);
							return;
						}
						if (!HeaderValue (request, "Origin").empty ())
						{
							std::string_view host = HeaderValue (request, "Host");
							// Without auth, a same-origin browser request could still come from a rebound DNS name
							if (!m_Server.IsAuthRequired ({path.data (), path.size ()}) && !IsRebindSafeHost (host))
							{
								LogPrint (eLogWarning, "TorrentsRPC: Rejected browser POST for host ", host,
									" without RPC auth (possible DNS rebinding); enable rpc auth to use a hostname");
								SendResponse (boost::beast::http::status::forbidden);
								return;
							}
						}

						static constexpr std::string_view appjson { "application/json" };
						// transmission-remote sends JSON with libcurl's default type. A browser can send this type
						// cross-origin without a preflight, but not without Origin or Sec-Fetch-Site
						static constexpr std::string_view urlencoded { "application/x-www-form-urlencoded" };
						auto contentType = HeaderValue (request, "Content-Type");
						if (contentType.starts_with (appjson) || (contentType == urlencoded &&
							HeaderValue (request, "Origin").empty () && HeaderValue (request, "Sec-Fetch-Site").empty ()))
						{

							JSONRPCHandler jsonHandler (tunnel);
							auto response = jsonHandler.HandleRequest (request.body ());
							if (!response.empty ())
								SendResponse (boost::beast::http::status::ok, response);
						}
						else
							SendResponse (boost::beast::http::status::unsupported_media_type);
					}
					else
					{
						LogPrint(eLogDebug, "TorrentRPC ", path, " not found ", tunnel);
						SendResponse (boost::beast::http::status::not_found);
					}
#else
					SendResponse (boost::beast::http::status::not_implemented, std::string ("Your boost version ") + BOOST_LIB_VERSION + " is too old");
#endif
					break;
				}
				case boost::beast::http::verb::options:
					SendResponse (boost::beast::http::status::no_content, "", true);
				break;
				case boost::beast::http::verb::get:
					HandleWeb (request);
				break;
				default:
					SendResponse (boost::beast::http::status::method_not_allowed);
			}
		}
	}

	void TorrentsRPCSession::SendResponse (boost::beast::http::status result, std::string_view data, bool isOptions)
	{
		m_Response.version (11); // HTTP/1.1
		m_Response.result (result);
		m_Response.set (boost::beast::http::field::server, "i2pd torrents RPC");
		SetSecurityHeaders (m_Response, false);
		if (!isOptions)
			m_Response.set(boost::beast::http::field::content_type, (result == boost::beast::http::status::ok) ? "application/json; charset=UTF-8" : "text/plain");
		m_Response.body () = data;
		m_Response.prepare_payload ();
		boost::beast::http::async_write (m_Socket, m_Response,
			[s = shared_from_this ()](const boost::system::error_code& ecode, size_t bytes_transferred)
			{
				if (ecode)
					LogPrint (eLogWarning, "TorrentsRPC: Failed to send response: ", ecode.message ());
			});
	}

	void TorrentsRPCSession::SendUnauthorizedResponse (bool suppressWwwAuthenticate)
	{
		m_Response = {};
		m_Response.version (11); // HTTP/1.1
		m_Response.result (boost::beast::http::status::unauthorized);
		m_Response.set (boost::beast::http::field::server, "i2pd torrents RPC");
		SetSecurityHeaders (m_Response, false);
		m_Response.set (boost::beast::http::field::content_type, "application/json; charset=UTF-8");
		if (!suppressWwwAuthenticate)
			m_Response.set (boost::beast::http::field::www_authenticate, "Basic realm=\"i2pd torrents RPC\"");
		m_Response.body () = "{\"result\":\"unauthorized\",\"authRequired\":true}";
		m_Response.prepare_payload ();
		boost::beast::http::async_write (m_Socket, m_Response,
			[s = shared_from_this ()](const boost::system::error_code& ecode, size_t bytes_transferred)
			{
				if (ecode)
					LogPrint (eLogWarning, "TorrentsRPC: Failed to send response: ", ecode.message ());
			});
	}

	void TorrentsRPCSession::SendRedirectResponse (std::string_view location)
	{
		m_Response = {};
		m_Response.version (11);
		m_Response.result (boost::beast::http::status::found);
		m_Response.set (boost::beast::http::field::server, "i2pd torrents web");
		m_Response.set (boost::beast::http::field::location, location);
		m_Response.prepare_payload ();
		boost::beast::http::async_write (m_Socket, m_Response,
			[s = shared_from_this ()](const boost::system::error_code& ecode, size_t bytes_transferred)
			{
				if (ecode)
					LogPrint (eLogWarning, "TorrentsRPC: Failed to send redirect: ", ecode.message ());
			});
	}

	static std::filesystem::path NormalizeDir (const std::filesystem::path& dir)
	{
		std::error_code ec;
		auto p = std::filesystem::weakly_canonical (dir, ec);
		if (ec) return {};
		p = p.lexically_normal ();
		if (!p.has_filename ()) p = p.parent_path (); // strip trailing separator
		return p;
	}

	static bool IsSameOrSubPath (const std::filesystem::path& p, const std::filesystem::path& base)
	{
		auto [ip, ib] = std::mismatch (p.begin (), p.end (), base.begin (), base.end ());
		return ib == base.end ();
	}

	// The <datadir>/torrents/web override must not overlap any torrent download tree,
	// otherwise a downloaded torrent (e.g. one named "web") could replace the management UI.
	static bool IsWebOverrideSafe (const std::filesystem::path& webDir, const TorrentsRPCServer& server)
	{
		auto web = NormalizeDir (webDir);
		if (web.empty ()) return false;
		for (const auto& it: server.GetTunnels ())
		{
			auto tunnel = it.second.lock ();
			if (!tunnel || tunnel->GetTorrentsDir ().empty ()) continue;
			auto dl = NormalizeDir (tunnel->GetTorrentsDir ());
			if (dl.empty () || IsSameOrSubPath (web, dl) || IsSameOrSubPath (dl, web))
			{
				static std::atomic<bool> warned { false };
				if (!warned.exchange (true))
				{
					LogPrint (eLogWarning, "TorrentsRPC: Ignoring web UI override ", web.string (),
						" because it overlaps torrents dir ", dl.string (), ", serving packaged UI");
				}
				return false;
			}
		}
		return true;
	}

	// <rpc path>/session: GET = status, POST = sign in (Basic credentials -> HttpOnly cookie), DELETE = sign out
	void TorrentsRPCSession::HandleWebSession (const boost::beast::http::request<boost::beast::http::string_body>& req, std::string_view rpcPath)
	{
		namespace http = boost::beast::http;
		auto tunnel = m_Server.GetTunnel (rpcPath);
		if (!tunnel)
		{
			SendResponse (http::status::not_found);
			return;
		}
		bool authRequired = m_Server.IsAuthRequired (rpcPath);
		auto cookies = HeaderValue (req, "Cookie");
		auto method = req.method ();
		if (method == http::verb::get)
		{
			bool authenticated = !authRequired || m_Server.CheckWebSession (tunnel, cookies);
			SendResponse (http::status::ok, std::string ("{\"authRequired\":") + (authRequired ? "true" : "false") +
				",\"authenticated\":" + (authenticated ? "true" : "false") + "}");
			return;
		}
		if (method != http::verb::post && method != http::verb::delete_)
		{
			SendResponse (http::status::method_not_allowed);
			return;
		}
		// state changes only from the web UI itself (custom header forces a CORS preflight)
		if (HeaderValue (req, "X-Requested-With") != "i2pd-web" || !IsSameOriginOrNoOrigin (req))
		{
			SendResponse (http::status::forbidden);
			return;
		}

		// cookie scope covers <base>rpc and <base>web/
		std::string base (rpcPath);
		while (!base.empty () && base.back () == '/') base.pop_back ();
		if (base.ends_with ("rpc")) base.resize (base.size () - 3);
		if (base.empty () || base.front () != '/') base.insert (0, "/");
		bool secure = boost::iequals (std::string (HeaderValue (req, "X-Forwarded-Proto")), "https");
		std::string attrs = "; Path=" + base + "; HttpOnly; SameSite=Strict" + (secure ? "; Secure" : "");

		if (method == http::verb::delete_)
		{
			m_Server.DeleteWebSessions (cookies);
			m_Response.set (http::field::set_cookie, std::string (WEB_SESSION_COOKIE) + "=" + attrs + "; Max-Age=0");
			SendResponse (http::status::ok, "{\"result\":\"success\"}");
			return;
		}

		if (!authRequired)
		{
			SendResponse (http::status::ok, "{\"result\":\"success\",\"authRequired\":false}");
			return;
		}
		auto client = GetClientAddress (req);
		if (m_Server.GetAuthLockoutRemaining (client))
		{
			SendResponse (http::status::too_many_requests);
			return;
		}
		auto authHeader = HeaderValue (req, "Authorization");
		bool ok = !authHeader.empty () && m_Server.CheckAuth (rpcPath, authHeader);
		m_Server.RecordAuthResult (client, ok);
		if (!ok)
		{
			SendUnauthorizedResponse (true);
			return;
		}
		bool persistent = req.body ().find ("\"remember\":true") != std::string::npos;
		auto token = m_Server.CreateWebSession (tunnel, persistent);
		m_Response.set (http::field::set_cookie, std::string (WEB_SESSION_COOKIE) + "=" + token + attrs +
			(persistent ? "; Max-Age=" + std::to_string (WEB_SESSION_PERSISTENT_TTL) : std::string ()));
		SendResponse (http::status::ok, "{\"result\":\"success\",\"authRequired\":true}");
	}

	void TorrentsRPCSession::HandleWeb (const boost::beast::http::request<boost::beast::http::string_body>& req)
	{
		static const std::map<std::string_view, std::pair<std::string_view, bool> > contentTypes =
		{
			{ ".html", { "text/html", true } },
			{ ".htm", { "text/html", true } },
			{ ".php", { "text/html", true } },
			{ ".css", { "text/css", true } },
			{ ".txt", { "text/plain", true } },
			{ ".js", { "application/javascript", true } },
			{ ".json", { "application/json", true } },
			{ ".xml", { "application/xml", true } },
			{ ".jpg", { "image/jpeg", false } },
			{ ".jpe", { "image/jpeg", false } },
			{ ".jpeg", { "image/jpeg", false } },
			{ ".png", { "image/png", false } },
			{ ".gif", { "image/gif", false } },
			{ ".tif", { "image/tiff", false } },
			{ ".tiff", { "image/tiff", false } },
			{ ".bmp", { "image/bmp", false } },
			{ ".ico", { "image/vnd.microsoft.icon", false } },
			{ ".svg", { "image/svg+xml", false } },
			{ ".svgz", { "image/svg+xml", false } },
			{ ".flv",  { "video/x-flv", false } },
			{ ".swf", { "application/x-shockwave-flash", false } }
		};

		std::string target {req.target ()};
		auto queryPos = target.find ('?');
		if (queryPos != std::string::npos)
			target.resize (queryPos);
		std::filesystem::path urlPath (target), fileSubUrl;
		bool isPathValid = false;
		auto subUrlPath = urlPath.begin ();
		if (subUrlPath != urlPath.end () && *subUrlPath == "/")
		{
			std::string tunnelPath ("/");
			subUrlPath++;
			if (subUrlPath != urlPath.end ())
			{
				if (*subUrlPath != "web")
				{
					tunnelPath += subUrlPath->string () + "/rpc";
					subUrlPath++;
					if (subUrlPath != urlPath.end ())
						isPathValid = *subUrlPath == "web";
				}
				else
				{
					isPathValid = true;
					tunnelPath += "rpc";
				}
			}
			if (isPathValid)
			{
				auto tunnel = m_Server.GetTunnel (tunnelPath);
				if (tunnel && tunnel->SupportsWeb ())
				{
					if (!target.empty () && target.back () != '/' && std::next (subUrlPath) == urlPath.end ())
					{
						SendRedirectResponse (target + "/");
						return;
					}
					subUrlPath++;
					fileSubUrl = std::accumulate (subUrlPath, urlPath.end (), std::filesystem::path{}, std::divides{});
				}
				else
				{
					LogPrint (eLogDebug, "TorrentsRPC: Tunnel not found or web is not supported ", tunnelPath);
					isPathValid = false;
				}
			}
		}
		if (!isPathValid || fileSubUrl.string ().find ("..") != std::string::npos || fileSubUrl == ".")
		{
			SendResponse (boost::beast::http::status::forbidden);
			return;
		}

		std::string contentType ("");
		std::filesystem::path relFile = fileSubUrl.empty () ? std::filesystem::path ("index.html") : fileSubUrl;
		auto overrideDir = i2p::fs::GetDataDir () / "torrents" / "web";
		std::filesystem::path systemPath = std::filesystem::path ("/usr/share/i2pd/torrents/web") / relFile;
		std::filesystem::path filePath;
		std::error_code fsEc;
		if (IsWebOverrideSafe (overrideDir, m_Server))
		{
			filePath = overrideDir / relFile;
			if (!std::filesystem::exists (filePath, fsEc) && std::filesystem::exists (systemPath, fsEc))
				filePath = std::move (systemPath);
		}
		else
			filePath = std::move (systemPath);
		if (fileSubUrl.empty ())
			contentType = "text/html; charset=utf-8";
		else
		{
			std::string ext = urlPath.extension ().string ();
			boost::to_lower (ext);
			auto it = contentTypes.find (ext);
			if (it != contentTypes.end ())
			{
				bool isText;
				std::tie (contentType, isText) = it->second;
				if (isText)
					contentType += "; charset=utf-8";
			}
		}

		boost::beast::error_code ec;
		boost::beast::http::file_body::value_type body;
		body.open (filePath.string ().c_str (), boost::beast::file_mode::scan, ec); // we can't use filePath.c_str () on Windows
		if (ec)
		{
			if (ec == boost::beast::errc::no_such_file_or_directory)
			{
				LogPrint (eLogWarning, "TorrentsRPC: Requested file not found ", filePath.string ());
				SendResponse (boost::beast::http::status::not_found);
			}
			else
				SendResponse (boost::beast::http::status::unknown, ec.message ());
			return;
		}

		m_WebResponse = boost::beast::http::response<boost::beast::http::file_body>{};
		m_WebResponse->result (boost::beast::http::status::ok);
		m_WebResponse->version(11);
		m_WebResponse->set (boost::beast::http::field::server, "i2pd torrents web");
		SetSecurityHeaders (*m_WebResponse, true);
		m_WebResponse->set (boost::beast::http::field::cache_control, "no-cache");
		if (!contentType.empty ())
			m_WebResponse->set (boost::beast::http::field::content_type, contentType);
		m_WebResponse->content_length (body.size());
		m_WebResponse->body () = std::move (body);
		boost::beast::http::async_write (m_Socket, *m_WebResponse,
			[s = shared_from_this ()](const boost::system::error_code& ecode, size_t bytes_transferred)
			{
				if (ecode)
					LogPrint (eLogWarning, "TorrentsRPC: Failed to send response: ", ecode.message ());
			});
	}

	TorrentsRPCServer::TorrentsRPCServer (std::string_view address, uint16_t port):
		RunnableServiceWithWork ("TRPC"),  m_Acceptor (GetService (),
			boost::asio::ip::tcp::endpoint (boost::asio::ip::make_address (address), port))
	{
	}

	void TorrentsRPCServer::Start ()
	{
		if (!IsRunning ())
		{
			StartIOService ();
			Accept ();
		}
	}

	void TorrentsRPCServer::Stop ()
	{
		if (IsRunning ())
		{
			m_Acceptor.cancel ();
			StopIOService ();
		}
	}

	void TorrentsRPCServer::AddTunnel (std::string_view path, std::shared_ptr<TorrentsTunnel> tunnel,
		bool auth, const std::string& user, const std::string& pass)
	{
		AuthEntry entry;
		if (auth)
		{
			entry.user = user;
			entry.basicHeader = i2p::http::CreateBasicAuthorizationString (user, pass);
			// Support optional hashed passwords in tunnels.conf:
			//   rpcpass = sha256:<64-hex>
			//   rpcpass = sha256:<salt>:<64-hex>
			static constexpr std::string_view sha256Prefix = "sha256:";
			if (pass.starts_with (sha256Prefix))
			{
				std::string_view rest (pass.data () + sha256Prefix.size (), pass.size () - sha256Prefix.size ());
				auto sep = rest.rfind (':');
				std::string_view hexPart = (sep != std::string_view::npos) ? rest.substr (sep + 1) : rest;
				std::string_view saltPart = (sep != std::string_view::npos) ? rest.substr (0, sep) : std::string_view {};
				if (hexPart.size () == 64)
				{
					try
					{
						boost::algorithm::unhex (hexPart.begin (), hexPart.end (), entry.passHash.begin ());
						entry.salt = std::string (saltPart);
						entry.isSha256 = true;
					}
					catch (const std::exception&)
					{
						LogPrint (eLogWarning, "TorrentsRPC: Invalid sha256 rpcpass format, treating as literal password");
					}
				}
			}
		}

		std::string rpcPath ("/");
		if (!path.empty ())
			rpcPath += std::string (path) + "/";
		// insert both paths rpc and rpc/
		rpcPath += "rpc";
		m_Tunnels.emplace (rpcPath, tunnel);
		if (auth)
			m_Auth.emplace (rpcPath, entry);

		rpcPath += "/";
		m_Tunnels.emplace (rpcPath, tunnel);
		if (auth)
			m_Auth.emplace (rpcPath, entry);
	}

	std::pair<boost::asio::ip::tcp::endpoint, std::string> TorrentsRPCServer::GetTunnelEndpoint (std::shared_ptr<TorrentsTunnel> tunnel) const
	{
		for (const auto& [path, weakTunnel] : m_Tunnels)
		{
			if (auto t = weakTunnel.lock(); t == tunnel)
			{
				return { m_Acceptor.local_endpoint(), path };
			}
		}
		return {};
	}

	std::shared_ptr<TorrentsTunnel> TorrentsRPCServer::GetTunnel (std::string_view path) const
	{
		auto it = m_Tunnels.find (path);
		if (it != m_Tunnels.end ())
			return it->second.lock ();
		return nullptr;
	}

	std::pair<bool, std::string> TorrentsRPCServer::GetAuth (std::string_view path) const
	{
		auto it = m_Auth.find (path);
		if (it == m_Auth.end ())
			return { false, "" };
		return { true, it->second.basicHeader };
	}

	bool TorrentsRPCServer::IsAuthRequired (std::string_view path) const
	{
		return m_Auth.find (path) != m_Auth.end ();
	}

	bool TorrentsRPCServer::CheckAuth (std::string_view path, std::string_view authHeader) const
	{
		auto it = m_Auth.find (path);
		if (it == m_Auth.end ())
			return true;
		const auto& entry = it->second;
		static constexpr std::string_view basicPrefix = "Basic ";
		if (!authHeader.starts_with (basicPrefix))
			return false;
		if (!entry.isSha256)
		{
			if (authHeader.size () != entry.basicHeader.size ())
				return false;
			return CRYPTO_memcmp (authHeader.data (), entry.basicHeader.data (), entry.basicHeader.size ()) == 0;
		}
		// Decode Basic base64 token into "user:pass"
		std::string_view b64 = authHeader.substr (basicPrefix.size ());
		// Basic credentials are padded base64: a length that is not a multiple of 4 would make
		// beast's decoder write past decoded_size () (it sizes for full 4-char groups only)
		if (b64.empty () || b64.size () > 4096 || (b64.size () % 4) != 0)
			return false;
		std::string decoded (boost::beast::detail::base64::decoded_size (b64.size ()) + 3, '\0');
		auto res = boost::beast::detail::base64::decode (decoded.data (), b64.data (), b64.size ());
		// beast stops reading at the first '=' or invalid character: only up to two '=' may follow
		std::string_view rest = b64.substr (res.second);
		if (res.first > decoded.size () || rest.size () > 2 || rest.find_first_not_of ('=') != std::string_view::npos)
			return false; // invalid characters or trailing garbage
		decoded.resize (res.first);
		auto colon = decoded.find (':');
		if (colon == std::string::npos)
			return false;
		std::string_view u (decoded.data (), colon);
		std::string_view p (decoded.data () + colon + 1, decoded.size () - colon - 1);
		bool userMatch = (u.size () == entry.user.size ()) &&
			(entry.user.empty () || CRYPTO_memcmp (u.data (), entry.user.data (), entry.user.size ()) == 0);
		std::string salted;
		salted.reserve (entry.salt.size () + p.size ());
		salted.append (entry.salt);
		salted.append (p);
		uint8_t digest[32];
		SHA256 (reinterpret_cast<const uint8_t *>(salted.data ()), salted.size (), digest);
		bool passMatch = (CRYPTO_memcmp (digest, entry.passHash.data (), 32) == 0);
		return userMatch && passMatch;
	}

	std::string TorrentsRPCServer::CreateWebSession (std::shared_ptr<TorrentsTunnel> tunnel, bool persistent)
	{
		uint8_t rnd[32];
		RAND_bytes (rnd, sizeof (rnd));
		std::string token;
		boost::algorithm::hex_lower (rnd, rnd + sizeof (rnd), std::back_inserter (token));
		auto now = i2p::util::GetSecondsSinceEpoch ();
		std::lock_guard<std::mutex> l(m_SessionsMutex);
		for (auto it = m_WebSessions.begin (); it != m_WebSessions.end ();)
			if (it->second.expires <= now || it->second.tunnel.expired ())
				it = m_WebSessions.erase (it);
			else
				++it;
		while (m_WebSessions.size () >= MAX_WEB_SESSIONS)
		{
			auto oldest = m_WebSessions.begin ();
			for (auto it = m_WebSessions.begin (); it != m_WebSessions.end (); ++it)
				if (it->second.expires < oldest->second.expires) oldest = it;
			m_WebSessions.erase (oldest);
		}
		m_WebSessions[HashSessionToken (token)] = { tunnel, now + (persistent ? WEB_SESSION_PERSISTENT_TTL : WEB_SESSION_TTL) };
		return token;
	}

	bool TorrentsRPCServer::CheckWebSession (std::shared_ptr<TorrentsTunnel> tunnel, std::string_view cookieHeader)
	{
		if (!tunnel || cookieHeader.empty ()) return false;
		auto now = i2p::util::GetSecondsSinceEpoch ();
		bool found = false;
		std::lock_guard<std::mutex> l(m_SessionsMutex);
		ForEachSessionCookie (cookieHeader, [&](std::string_view token)
		{
			if (found) return;
			auto it = m_WebSessions.find (HashSessionToken (token)); // hashed: lookup timing reveals nothing about the token
			if (it == m_WebSessions.end ()) return;
			if (it->second.expires <= now) { m_WebSessions.erase (it); return; }
			found = it->second.tunnel.lock () == tunnel;
		});
		return found;
	}

	void TorrentsRPCServer::DeleteWebSessions (std::string_view cookieHeader)
	{
		std::lock_guard<std::mutex> l(m_SessionsMutex);
		ForEachSessionCookie (cookieHeader, [this](std::string_view token)
		{
			m_WebSessions.erase (HashSessionToken (token));
		});
	}

	uint64_t TorrentsRPCServer::GetAuthLockoutRemaining (const std::string& client)
	{
		std::lock_guard<std::mutex> l(m_SessionsMutex);
		auto it = m_AuthFailures.find (client);
		if (it == m_AuthFailures.end ()) return 0;
		auto now = i2p::util::GetSecondsSinceEpoch ();
		return it->second.lockedUntil > now ? it->second.lockedUntil - now : 0;
	}

	void TorrentsRPCServer::RecordAuthResult (const std::string& client, bool success)
	{
		std::lock_guard<std::mutex> l(m_SessionsMutex);
		if (success)
		{
			m_AuthFailures.erase (client);
			return;
		}
		auto now = i2p::util::GetSecondsSinceEpoch ();
		if (m_AuthFailures.size () >= AUTH_MAX_TRACKED && !m_AuthFailures.count (client))
		{
			for (auto it = m_AuthFailures.begin (); it != m_AuthFailures.end ();)
				if (it->second.lockedUntil <= now && now > it->second.lastFailure + AUTH_FAILURE_WINDOW)
					it = m_AuthFailures.erase (it);
				else
					++it;
			if (m_AuthFailures.size () >= AUTH_MAX_TRACKED)
				m_AuthFailures.erase (m_AuthFailures.begin ());
		}
		auto& entry = m_AuthFailures[client];
		if (now > entry.lastFailure + AUTH_FAILURE_WINDOW) entry.count = 0;
		entry.count++;
		entry.lastFailure = now;
		if (entry.count >= AUTH_MAX_FAILURES)
		{
			entry.lockedUntil = now + AUTH_LOCKOUT;
			entry.count = 0;
			LogPrint (eLogWarning, "TorrentsRPC: Too many auth failures from ", client, ", locked out for ", AUTH_LOCKOUT, " seconds");
		}
		else
			LogPrint (eLogWarning, "TorrentsRPC: Auth failure from ", client);
	}

	void TorrentsRPCServer::Accept ()
	{
		m_Acceptor.async_accept (boost::asio::make_strand (GetService ()),
			[this](const boost::system::error_code& ecode, boost::asio::ip::tcp::socket socket)
			{
				if (!ecode)
				{
					LogPrint (eLogDebug, "TorrentsRPC: Accepted incoming request");
					auto session = std::make_shared<TorrentsRPCSession>(*this, std::move(socket));
					session->ReceiveRequest ();
				}
				if (ecode != boost::asio::error::operation_aborted && ecode != boost::asio::error::no_descriptors)
					Accept ();
			});
	}
}
}

#endif
