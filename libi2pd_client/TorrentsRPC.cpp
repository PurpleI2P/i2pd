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
#include <functional>
#include <filesystem>
#include "Base.h"
#include "Log.h"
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
		response["download-dir-free-space"] = 9999999999; // TODO:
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
			boost::beast::detail::base64::decode (torrentFileContent.data (), b64torrent.data (), b64torrent.size ());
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
			{ "creator", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(""); } }, // TODO: extract from "created by" dictionary key
			{ "addedDate", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(0); } }, // TODO:
			{ "dateCreated", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(0); } }, // TODO:
			{ "doneDate", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(0); } }, // TODO:
			{ "activityDate", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(0); } }, // TODO:
			{ "isPrivate", [](std::shared_ptr<Torrent> torrent) { return boost::json::value(false); } } // TODO:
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
		if (!torrentIds.empty ())
			m_Tunnel->VerifyTorrent (torrentIds[0]); // TODO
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
		response["downloadSpeed"] = downloadRate;
		response["uploadSpeed"] = uploadRate;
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
			switch (request.method())
			{
				case boost::beast::http::verb::post:
				{
#ifdef JSON_SUPPORTED
					auto path = request.target ();
					auto tunnel = m_Server.GetTunnel ( {path.data (), path.size ()}); // boost::beast::string_view to std::string_view
					if (tunnel)
					{
						auto [authRequired, authString] = m_Server.GetAuth ({path.data (), path.size ()});
						if (authRequired && request[boost::beast::http::field::authorization] != authString)
						{
							SendUnauthorizedResponse ();
							return;
						}

						static constexpr std::string_view appjson { "application/json" };
						if (request[boost::beast::http::field::content_type].starts_with (appjson) || // starts with
							request[boost::beast::http::field::content_type] == "application/x-www-form-urlencoded")
						{

							JSONRPCHandler jsonHandler (tunnel);
							auto response = jsonHandler.HandleRequest (request.body ());
							if (!response.empty ())
								SendResponse (boost::beast::http::status::ok, response);
						}
						else
							SendResponse (boost::beast::http::status::no_content);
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
		m_Response.set (boost::beast::http::field::access_control_allow_origin, "*");
		m_Response.set (boost::beast::http::field::access_control_allow_headers, "Content-Type, Authorization");
		if (isOptions)
			m_Response.set (boost::beast::http::field::access_control_allow_methods, "GET, POST, OPTIONS");
		else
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

	void TorrentsRPCSession::SendUnauthorizedResponse ()
	{
		m_Response.version (11); // HTTP/1.1
		m_Response.result (boost::beast::http::status::unauthorized);
		m_Response.set (boost::beast::http::field::server, "i2pd torrents RPC");
		m_Response.set (boost::beast::http::field::www_authenticate, "Basic realm=\"i2pd torrents RPC\"");
		m_Response.prepare_payload ();
		boost::beast::http::async_write (m_Socket, m_Response,
			[s = shared_from_this ()](const boost::system::error_code& ecode, size_t bytes_transferred)
			{
				if (ecode)
					LogPrint (eLogWarning, "TorrentsRPC: Failed to send response: ", ecode.message ());
			});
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
		auto filePath = i2p::fs::GetDataDir () / "torrents" / "web";
		if (fileSubUrl.empty ())
		{
			filePath /= "index.html";
			contentType = "text/html; charset=utf-8";
		}
		else
		{
			filePath /= fileSubUrl;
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
		std::string rpcPath ("/");
		if (!path.empty ())
			rpcPath += std::string (path) + "/";
		// insert both pathes rpc and rpc/
		rpcPath += "rpc";
		m_Tunnels.emplace (rpcPath, tunnel);
		if (auth)
			m_Auth.emplace (rpcPath, i2p::http::CreateBasicAuthorizationString (user, pass));

		rpcPath += "/";
		m_Tunnels.emplace (rpcPath, tunnel);
		if (auth)
			m_Auth.emplace (rpcPath, i2p::http::CreateBasicAuthorizationString (user, pass));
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

	std::pair<bool, std::string>  TorrentsRPCServer::GetAuth (std::string_view path) const
	{
		auto it = m_Auth.find (path);
		if (it == m_Auth.end ())
			return { false, "" };
		return { true, it->second };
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
