/*
* Copyright (c) 2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef NO_TORRENTS

#include <fstream>
#include <boost/algorithm/string.hpp>
#include <boost/algorithm/hex.hpp>
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/ini_parser.hpp>
#include "Log.h"
#include "Timestamp.h"
#include "I2PEndian.h"
#include "Base.h"
#include "AddressBook.h"
#include "ClientContext.h"
#include "TorrentsTunnel.h"

namespace i2p
{
namespace torrents
{
	TorrentsTunnel::TorrentsTunnel (std::string_view name, std::shared_ptr<i2p::client::ClientDestination> localDestination,
		std::string_view torrentsDir, std::string_view trackers, bool dht, std::string_view dhtFileName, bool web):
		i2p::client::I2PService (localDestination), m_Name (name), m_DHTFileName (dhtFileName), m_PeerID ("-I2PD-"),
		m_TorrentsDir (torrentsDir), m_TrackerRequestsCheckTimer (GetService ()),
		m_KeepAliveCheckTimer (GetService ()), m_ReconnectCheckTimer (GetService ()),
		m_TorrentsStatusUpdateTimer (GetService ()), m_Web (web)
	{
		if (localDestination)
			m_PeerID += localDestination->GetIdentHash ().ToBase64 ();
		m_PeerID.resize (20, '0');
		if (!trackers.empty ())
		{
			// parse param
			std::vector<std::string> trackersList;
			boost::split(trackersList, trackers, boost::is_any_of(","), boost::token_compress_on);
			// exclude duplicates
			std::unordered_map<i2p::data::IdentHash, i2p::http::URL> hosts;
			for (const auto& it: trackersList)
			{
				i2p::http::URL url (it);
				if (url.schema == "udp" && !url.port)
					url.port = DATAGRAM_TRACKER_DEFAULT_PORT;
				auto address = i2p::client::context.GetAddressBook ().GetAddress (url.host);
				if (address && address->IsIdentHash ())
				{
					auto [it1, inserted] = hosts.emplace (address->identHash, url);
					if (!inserted && url.schema == "udp" && it1->second.schema == "http")
						it1->second = url; // replace http address by udp address
				}
				else
					LogPrint (eLogInfo, "TorrentsTunnel: Unexepcted tracker host ", url.host);
			}
			// create common trackers
			for (const auto& it: hosts)
				m_Trackers.emplace_back (TrackerInfo{ it.second, true, 0, 0, 0 });
		}
		if (dht)
			m_DHT = std::make_unique<TorrentsDHT>(*this, TORRENT_PORT + (localDestination ? localDestination->GetRng()() % (65535 - TORRENT_PORT - 1) : 1), m_DHTFileName);
	}

	void TorrentsTunnel::Start ()
	{
		i2p::client::I2PService::Start ();
		{
			std::lock_guard<std::mutex> l(m_VerificationMutex);
			m_IsVerificationStopped = false;
		}
		m_DiskIOService.Start ();
		auto prevNumRatchetInboundTags = GetLocalDestination ()->GetNumRatchetInboundTags ();
		auto dgramDest = GetLocalDestination ()->CreateDatagramDestination (true, i2p::datagram::eDatagramV1); // V1 for DHT
		if (dgramDest)
		{
			GetLocalDestination ()->SetNumRatchetInboundTags (prevNumRatchetInboundTags); // we don't need to overwrite number of tags for DHT/datagram trackers
			dgramDest->SetRawReceiver (std::bind (&TorrentsTunnel::HandleRecvFromI2PRaw,
				std::static_pointer_cast<TorrentsTunnel>(shared_from_this ()),
				std::placeholders::_1, std::placeholders::_2, std::placeholders::_3, std::placeholders::_4));
		}
		if (m_DHT) m_DHT->Start ();

		Accept ();

		if (!m_TorrentsDir.empty() && std::filesystem::exists (m_TorrentsDir) &&
			std::filesystem::is_directory (m_TorrentsDir))
		{
			// .torrent files first
			for (const auto& it: std::filesystem::directory_iterator (m_TorrentsDir))
				if (std::filesystem::is_regular_file (it.status()) && it.path ().extension () == ".torrent")
					ReadTorrentFile (it.path ());
			// .magnet files after
			for (const auto& it: std::filesystem::directory_iterator (m_TorrentsDir))
				if (std::filesystem::is_regular_file (it.status()) && it.path ().extension () == ".magnet")
					ReadMagnetFile (it.path ());
        }

		ScheduleTrackerRequestsCheck ();
		ScheduleReconnectCheck ();
		ScheduleKeepAliveCheck ();
		ScheduleStatusUpdate ();
	}

	void TorrentsTunnel::Stop ()
	{
		if (m_DHT) m_DHT->Stop ();
		auto localDestination = GetLocalDestination ();
		if (localDestination)
		{
			localDestination->StopAcceptingStreams ();
			auto dgramDest = localDestination->GetDatagramDestination ();
			if (dgramDest)
				dgramDest->ResetRawReceiver ();
		}
		m_TrackerRequestsCheckTimer.cancel ();
		m_KeepAliveCheckTimer.cancel ();
		m_ReconnectCheckTimer.cancel ();
		m_TorrentsStatusUpdateTimer.cancel ();
		StopVerification ();
		for (auto it: m_Torrents)
			StopTorrent (it.second);
		m_Torrents.clear ();
		m_DiskIOService.Stop ();
		i2p::client::I2PService::ClearHandlers (); // close connections
		i2p::client::I2PService::Stop ();
	}

	void TorrentsTunnel::ReadTorrentFile (const std::filesystem::path& torrentFilePath)
	{
		std::shared_ptr<Torrent> torrent;
 		std::ifstream s(torrentFilePath, std::ifstream::binary);
		if (s)
		{
			s.seekg (0,std::ios::end);
			size_t len = s.tellg ();
			if (len > 0)
			{
				s.seekg(0, std::ios::beg);
				char * buf = new char[len];
				s.read(buf, len);
				torrent = std::make_shared<Torrent>(std::string_view{buf, len});
				delete[] buf;
			}
			else
				LogPrint (eLogError, "TorrentsTunnel: Empty file ", torrentFilePath);
		}
		else
			LogPrint (eLogError, "TorrentsTunnel: Can't open file ", torrentFilePath);

		if (torrent && !torrent->IsValid ())
		{
			LogPrint (eLogError, "TorrentsTunnel: Invalid torrent file ", torrentFilePath, ". Skipped");
			torrent = nullptr;
		}
		if (torrent)
		{
			torrent->SetFullPath (m_TorrentsDir/std::filesystem::path (torrent->GetName ()));
			InsertTorrent (torrent);
			InitTorrentFiles (torrent);
		}
	}

	void TorrentsTunnel::SaveTorrentFile (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent) return;
		auto torrentFilePath = torrent->GetFullPath (); torrentFilePath += ".torrent";
		std::ofstream f(torrentFilePath, std::ofstream::binary);
		if (f)
		{
			auto content = torrent->CreateTorrentFileContent ();
			f.write (content.data (), content.size ());
		}
		else
			LogPrint (eLogError, "TorrentsTunnel: Can't open ", torrentFilePath);
	}

	void TorrentsTunnel::InitTorrentFiles (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent || torrent->GetError () == eTorrentErrorMalformedMetaInfo) return;

		bool completed = true;
		for (auto it: torrent->GetFiles ())
		{
			if (torrent->IsSingleFile ())
				it->SetFullPath (torrent->GetFullPath ());
			else
				it->UpdateFullPath (torrent->GetFullPath ());
			if (!it->IsPadding () && it->GetFileLength () && !std::filesystem::exists (it->GetFullFilePath ()))
				completed = false;
		}
		if (completed)
		{
			for (auto it: torrent->GetFiles ())
				it->CreateIfEmpty ();
			torrent->SetComplete ();
		}

		auto resumeFilePath = torrent->GetFullPath (); resumeFilePath += ".resume";
		if (std::filesystem::exists (resumeFilePath))
		{
			if (!torrent->IsComplete ())
			{
				std::ifstream rs(resumeFilePath, std::ifstream::binary);
				if (rs)
				{
					rs.seekg (0,std::ios::end);
					size_t l = rs.tellg ();
					if (l > 0)
					{
						rs.seekg(0, std::ios::beg);
						std::vector<uint8_t> bitfield(l);
						rs.read((char *)bitfield.data (), l);
						if (torrent->ApplyBitfield (bitfield))
							CompleteTorrent (torrent);
					}
				}
			}
			else
				std::filesystem::remove (resumeFilePath);
		}
		if (!torrent->IsComplete () && torrent->HasPaddings ())
			torrent->SetPaddingBlocks ();
	}

	void TorrentsTunnel::SaveMagnetFile (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent) return;
		auto filename = m_TorrentsDir/(torrent->GetInfoHash ().ToHexString () + ".magnet");
		boost::property_tree::ptree pt;
		pt.put ("dn", torrent->GetName ());
		pt.put ("tr", torrent->GetAnnounce ());
		try
		{
			boost::property_tree::write_ini (filename.string (), pt, 0, std::locale::classic());
		}
		catch (std::exception& ex)
		{
			LogPrint (eLogInfo, "TorrentsTunel: Can't save magnet file ", filename.string (), " : ", ex.what ());
		}
	}

	void TorrentsTunnel::ReadMagnetFile (const std::filesystem::path& magnetFilePath)
	{
		if (magnetFilePath.extension () != ".magnet" || !std::filesystem::exists (magnetFilePath)) return;
		auto hexStr = magnetFilePath.stem ().string ().substr (0, 40);
		Torrent::InfoHash infoHash;
		try
		{
			boost::algorithm::unhex (hexStr.begin(), hexStr.end(), infoHash.begin());
		}
		catch (std::exception& ex)
		{
			LogPrint (eLogInfo, "TorentsTunnel: Can't unhex magnet hash for filename ", magnetFilePath);
			return;
		}
		if (m_Torrents.contains (infoHash))
		{
			LogPrint (eLogInfo, "TorentsTunnel: Torrent with info hash ", infoHash.ToHexString (), " already exists");
			return;
		}
		std::string name, announce;
		boost::property_tree::ptree pt;
		try
		{
			boost::property_tree::read_ini (magnetFilePath.string (), pt, std::locale::classic());
			name = pt.get ("dn", "");
			announce = pt.get ("tr", "");
		}
		catch (std::exception& ex)
		{
			LogPrint (eLogInfo, "TorrentsTunnel: Can't load magnet file ", magnetFilePath.string (), " : ", ex.what ());
			// continue
		}
		AddMagnet (infoHash, name, announce);
	}

	void TorrentsTunnel::CompleteTorrent (std::shared_ptr<Torrent> torrent)
	{
		boost::asio::post (GetDiskIOService (), [this, torrent]()
		{
			bool completed = true;
			for (auto it: torrent->GetFiles ())
			{
				if (!it->GetFileLength ())
				{
					it->CreateIfEmpty ();
					it->Complete ();
				}
				else if (!it->IsPadding ())
				{
					auto partFilePath = it->GetFullFilePath (); partFilePath += ".part";
					if (std::filesystem::exists (partFilePath))
					{
						it->Close (); // make sure file is closed before renaming
						std::error_code ec;
						std::filesystem::rename (partFilePath, it->GetFullFilePath (), ec);
						if (!ec)
							it->Complete ();
						else
						{
							completed = false;
							LogPrint (eLogError, "TorrentsTunnel: Can't rename ", partFilePath);
						}
					}
					else
					{
						LogPrint (eLogError, "TorrentsTunnel: ", partFilePath, " doesn't exist");
						it->Complete ();
					}
				}
			}

			if (completed)
			{
				torrent->SetComplete ();
				torrent->SaveTorrentResumeFile ();
				LogPrint (eLogInfo, "TorrentsTunnel: Download complete ", torrent->GetFullPath ());

				boost::asio::post (GetService (), [this, torrent]()
					{
						// inform trackers that we are done
						RequestTorrentTrackers (torrent, eTrackerAnnounceEventCompleted);
						// close connections with seeds and reset stats for remaining
						auto conns = torrent->GetConnections ();
						for (auto it: conns)
							it->TorrentComplete ();
					});
			}
		});
	}

	void TorrentsTunnel::VerifyAndCompleteTorrent (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent || torrent->IsComplete ()) return;
		QueueVerification (torrent, false, true);
	}

	std::shared_ptr<Torrent> TorrentsTunnel::FindTorrent (const Torrent::InfoHash& infoHash) const
	{
		std::lock_guard<std::mutex> l(m_TorrentsMutex);
		auto it = m_Torrents.find (infoHash);
		if (it != m_Torrents.end ())
			return it->second;
		return nullptr;
	}

	std::shared_ptr<Torrent> TorrentsTunnel::FindTorrentByID (int id) const
	{
		std::lock_guard<std::mutex> l(m_TorrentsMutex);
		auto it = m_TorrentsByID.find (id);
		if (it != m_TorrentsByID.end ())
			return it->second.lock ();
		return nullptr;
	}

	std::vector<int> TorrentsTunnel::GetTorrentIDs () const
	{
		std::vector<int> ids;
		std::lock_guard<std::mutex> l(m_TorrentsMutex);
		for (const auto& it: m_TorrentsByID)
			if (!it.second.expired ()) ids.push_back (it.first);
		return ids;
	}

	std::list<std::shared_ptr<Torrent> > TorrentsTunnel:: GetTorrents () const
	{
		std::list<std::shared_ptr<Torrent> > torrents;
		std::lock_guard<std::mutex> l(m_TorrentsMutex);
		for (const auto& it: m_Torrents)
			torrents.push_back (it.second);
		return torrents;
	}

	std::pair<std::shared_ptr<Torrent>, int> TorrentsTunnel::AddTorrent (std::string_view torrentFileContent)
	{
		auto torrent = std::make_shared<Torrent> (torrentFileContent);
		if (!torrent->IsValid () || torrent->GetError () != eTorrentErrorNoError || torrent->GetName ().empty ())
		{
			LogPrint (eLogError, "TorrentsTunnel: Rejecting invalid torrent ", (int)torrent->GetError ());
			return { nullptr, 0 };
		}
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			auto it = m_Torrents.find (torrent->GetInfoHash ());
			if (it != m_Torrents.end ())
				return { it->second, FindTorrentID (it->second) };
		}
		torrent->SetFullPath (m_TorrentsDir/std::filesystem::path (torrent->GetName ()));
		auto [id, inserted] = InsertTorrent (torrent);
		if (inserted)
			boost::asio::post (GetDiskIOService (), [this, torrent]()
				{
					SaveTorrentFile (torrent);
					InitTorrentFiles (torrent);
				});
		if (!torrent->GetError ())
			boost::asio::post (GetService (), [this, torrent]
			{
				RequestTorrentTrackers (torrent, eTrackerAnnounceEventNone);
				if (m_DHT) m_DHT->GetPeersAndAnnounce (torrent);
			});
		return { torrent, id };
	}

	std::pair<std::shared_ptr<Torrent>, int> TorrentsTunnel::AddMagnet (std::string_view magnet)
	{
		// magnet:?xt=urn:btih:<hash>&dn=<name>&tr=<tracker>
		static constexpr std::string_view magnetPrefix { "magnet:?" };
		if (magnet.starts_with (magnetPrefix))
		{
			Torrent::InfoHash infoHash;
			bool isInfoHashFound = false;
			std::string announce, name, hexStr;
			magnet = magnet.substr (magnetPrefix.size ());
			while (!magnet.empty())
			{
				auto pos = magnet.find ('&');
				std::string_view param;
				if (pos != std::string::npos)
				{
					param = magnet.substr (0, pos);
					magnet = magnet.substr (pos + 1);
				}
				else
				{
					param = magnet;
					magnet = "";
				}
				static constexpr std::string_view hashPrefix { "xt=urn:btih:" };
				static constexpr std::string_view trackerPrefix { "tr=" };
				static constexpr std::string_view namePrefix { "dn=" };
				if (param.starts_with (hashPrefix))
				{
					if (param.size () == hashPrefix.size () + infoHash.size ()*2)
					{
						// hex string
						hexStr = param.substr (hashPrefix.size (), infoHash.size ()*2);
						try
						{
							boost::algorithm::unhex (hexStr.begin(), hexStr.end(), infoHash.begin());
							isInfoHashFound = true;
						}
						catch (std::exception& ex)
						{
							LogPrint (eLogInfo, "TorentsTunnel: Can't unhex magnet hash ", hexStr);
						}
					}
					else
					{
						std::string b32 (param.substr (hashPrefix.size ()));
						boost::algorithm::to_lower (b32);
						if (i2p::data::Base32ToByteStream (b32, infoHash.data (), infoHash.size ()) == infoHash.size ())
						{
							// base32 string
							isInfoHashFound = true;
							hexStr = infoHash.ToHexString ();
						}
						else
							LogPrint (eLogInfo, "TorentsTunnel: Unexpected magnet param ", param);
					}
				}
				else if (param.starts_with (trackerPrefix))
					announce = i2p::http::UrlDecode (param.substr (trackerPrefix.size ()));
				else if (param.starts_with (namePrefix))
					name = i2p::http::UrlDecode (param.substr (namePrefix.size ()));
			}
			if (isInfoHashFound)
			{
				{
					std::lock_guard<std::mutex> l(m_TorrentsMutex);
					auto it = m_Torrents.find (infoHash);
					if (it != m_Torrents.end ())
						return { it->second, FindTorrentID (it->second) };
				}
				auto [torrent, id] = AddMagnet (infoHash, name.empty () ? hexStr : name, announce);
				boost::asio::post (GetDiskIOService (), [this, torrent]()
				{
					SaveMagnetFile (torrent);
				});
				return { torrent, id };
			}
		}
		return { nullptr, 0 };
	}

	std::pair<std::shared_ptr<Torrent>, int> TorrentsTunnel::AddMagnet (
		const Torrent::InfoHash& infoHash, std::string_view name, std::string_view announce)
	{
		auto torrent = std::make_shared<Torrent> (infoHash);
		if (!announce.empty ()) torrent->SetAnnounce (announce);
		if (!name.empty ()) torrent->SetName (name);
		auto [id, inserted] = InsertTorrent (torrent);
		if (inserted)
			boost::asio::post (GetService (), [this, torrent]
			{
				RequestTorrentTrackers (torrent, eTrackerAnnounceEventNone);
				if (m_DHT) m_DHT->GetPeersAndAnnounce (torrent);
			});
		return { torrent, id };
	}

	std::pair<std::shared_ptr<Torrent>, int> TorrentsTunnel::AddInfoHash (const Torrent::InfoHash& infoHash)
	{
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			auto it = m_Torrents.find (infoHash);
			if (it != m_Torrents.end ())
				return { it->second, FindTorrentID (it->second) };
		}
		auto [torrent, id] = AddMagnet (infoHash, infoHash.ToHexString (), "");
		boost::asio::post (GetDiskIOService (), [this, torrent]()
		{
			SaveMagnetFile (torrent);
		});
		return { torrent, id };
	}

	std::pair<int, bool> TorrentsTunnel::InsertTorrent (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent) return { 0, false };
		std::lock_guard<std::mutex> l(m_TorrentsMutex);
		if (m_Torrents.emplace (torrent->GetInfoHash (), torrent).second)
		{
			int id = 1;
			if (!m_TorrentsByID.empty ())
				id = m_TorrentsByID.rbegin ()->first + 1;
			m_TorrentsByID.emplace (id, torrent);
			if (!torrent->GetAnnounce ().empty ())
				torrent->SetAnnounceTrackerID (AddTracker (torrent->GetAnnounce (), false)); // add announce to trackers
			return { id, true };
 		}
 		else // already exists, find id
			return { FindTorrentID (torrent), false };
		return  { 0, false };
	}

	bool TorrentsTunnel::RemoveTorrent (int id, bool deleteFiles)
	{
		std::shared_ptr<Torrent> torrent;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			auto it = m_TorrentsByID.find (id);
			if (it == m_TorrentsByID.end ()) return false;
			torrent = it->second.lock ();
			m_TorrentsByID.erase (it);
			if (!torrent) return false;
			m_Torrents.erase (torrent->GetInfoHash ());
		}
		boost::asio::post (GetService (), [this, torrent, deleteFiles]()
			{
				RemoveTorrent (torrent, deleteFiles);
			});
		return true;
	}

	void TorrentsTunnel::RemoveAllTorrents (bool deleteFiles)
	{
		std::list<std::shared_ptr<Torrent> > torrentsToRemove;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			for (const auto& it: m_Torrents)
				torrentsToRemove.push_back (it.second);
			m_Torrents.clear ();
			m_TorrentsByID.clear ();
		}
		boost::asio::post (GetService (), [this, torrentsToRemove = std::move (torrentsToRemove), deleteFiles]()
		{
			for (auto it: torrentsToRemove)
				RemoveTorrent (it, deleteFiles);
		});
	}

	void TorrentsTunnel::RemoveTorrent (std::shared_ptr<Torrent> torrent, bool deleteFiles)
	{
		if (!torrent) return;
		CancelVerification (torrent);
		StopTorrent (torrent);
		boost::asio::post (GetDiskIOService (), [this, torrent, deleteFiles]()
			{
				// delete magnet file
				auto magnetFile = m_TorrentsDir/(torrent->GetInfoHash ().ToHexString () + ".magnet");
				if (std::filesystem::exists (magnetFile))
					std::filesystem::remove (magnetFile);
				// check path
				auto fullPath = torrent->GetFullPath ();
				auto rel = std::filesystem::relative (fullPath, m_TorrentsDir);
				if (rel.empty () || rel == ".")
				{
					LogPrint (eLogError, "TorrentsTunnel: Torrent's path ", fullPath, " is not inside torrents dir ", m_TorrentsDir);
					return;
				}
				// delete torrent file
				auto torrentFilePath = fullPath; torrentFilePath += ".torrent";
				std::error_code ec;
				std::filesystem::remove (torrentFilePath, ec);
				if (ec)
					LogPrint (eLogError, "TorrentsTunnel: Can't delete ", torrentFilePath);
				// delete resume file
				auto resumeFilePath = fullPath; resumeFilePath += ".resume";
				if (std::filesystem::exists (resumeFilePath))
				{
					std::filesystem::remove (resumeFilePath, ec);
					if (ec)
						LogPrint (eLogError, "TorrentsTunnel: Can't delete ", resumeFilePath);
				}
				if (deleteFiles)
				{
					if (!fullPath.empty () && fullPath != m_TorrentsDir && std::filesystem::exists (fullPath))
					{
						std::filesystem::remove_all (fullPath, ec);
						if (ec)
							LogPrint (eLogError, "TorrentsTunnel: Can't delete ", fullPath);
					}
					if (!fullPath.empty () && fullPath != m_TorrentsDir)
					{
						auto partFilePath = fullPath; partFilePath += ".part";
						if (std::filesystem::exists (partFilePath))
						{
							std::filesystem::remove (partFilePath, ec);
							if (ec)
								LogPrint (eLogError, "TorrentsTunnel: Can't delete ", partFilePath);
						}
					}
				}
			});
	}

	int TorrentsTunnel::FindTorrentID (std::shared_ptr<Torrent> torrent) const
	{
		if (torrent)
		{
			auto it = std::find_if (m_TorrentsByID.begin (), m_TorrentsByID.end (),
				[torrent](const auto& torrentByID)
				{
					return torrentByID.second.lock () == torrent;
				});
			if (it != m_TorrentsByID.end ())
				return it->first;
		}
		return 0;
	}

	bool TorrentsTunnel::StopTorrent (int id)
	{
		std::shared_ptr<Torrent> torrent;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			auto it = m_TorrentsByID.find (id);
			if (it == m_TorrentsByID.end ()) return false;
			torrent = it->second.lock ();
			if (!torrent) return false;
		}
		boost::asio::post (GetService (), [this, torrent]()
			{
				CancelVerification (torrent);
				StopTorrent (torrent);
			});
		return true;
	}

	void TorrentsTunnel::StopTorrent (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent) return;
		torrent->SetStopped (true);
		torrent->UpdateStatus (i2p::util::GetMonotonicSeconds ());
		// inform trackers that we stopped
		RequestTorrentTrackers (torrent, eTrackerAnnounceEventStopped);
		// close connections
		auto connections = torrent->GetConnections ();
		for (auto it: connections)
			it->Close ();
		// save bitfield and close files
		boost::asio::post (GetDiskIOService (), [torrent]()
			{
				for (auto it: torrent->GetFiles ())
					it->Close ();
				torrent->SaveTorrentResumeFile ();
			});
	}

	void TorrentsTunnel::StopAllTorrents ()
	{
		std::list<std::shared_ptr<Torrent> > torrentsToStop;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			for (const auto& it: m_Torrents)
				torrentsToStop.push_back (it.second);
		}
		boost::asio::post (GetService (), [this, torrentsToStop = std::move (torrentsToStop)]()
		{
			for (auto it: torrentsToStop) // TODO: announce with random intervals
			{
				CancelVerification (it);
				StopTorrent (it);
			}
		});
	}

	bool TorrentsTunnel::StartTorrent (int id)
	{
		std::shared_ptr<Torrent> torrent;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			auto it = m_TorrentsByID.find (id);
			if (it == m_TorrentsByID.end ()) return false;
			torrent = it->second.lock ();
			if (!torrent) return false;
		}
		boost::asio::post (GetService (), [this, torrent]()
			{
				StartTorrent (torrent);
			});
		return true;
	}

	void TorrentsTunnel::StartTorrent (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent) return;
		if (torrent->IsStopped ())
		{
			std::lock_guard<std::mutex> l(m_VerificationMutex);
			auto verification = FindVerification (torrent);
			if (verification && !verification->isFinalCheck)
			{
				verification->restart = true; // start after verification
				return;
			}
		}
		// a manual start retries after an I/O error; otherwise the status update
		// would stop the torrent again right away. The next failed read or write sets it again.
		if (torrent->GetError () == eTorrentErrorFilesystemError)
			torrent->SetError (eTorrentErrorNoError);
		if (torrent->GetError () != eTorrentErrorNoError) return; // malformed or unsupported metainfo
		torrent->SetStopped (false);
		// inform trackers that we started
		RequestTorrentTrackers (torrent, eTrackerAnnounceEventStarted);
	}

	void TorrentsTunnel::StartAllTorrents ()
	{
		std::list<std::shared_ptr<Torrent> > torrentsToStart;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			for (const auto& it: m_Torrents)
				torrentsToStart.push_back (it.second);
		}
		boost::asio::post (GetService (), [this, torrentsToStart = std::move (torrentsToStart)]()
		{
			for (auto it: torrentsToStart) // TODO: announce with random intervals
				StartTorrent (it);
		});
	}

	bool TorrentsTunnel::VerifyTorrent (int id)
	{
		std::shared_ptr<Torrent> torrent;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			auto it = m_TorrentsByID.find (id);
			if (it == m_TorrentsByID.end ()) return false;
			torrent = it->second.lock ();
			if (!torrent) return false;
		}
		boost::asio::post (GetService (), [this, torrent]()
		{
			{
				std::lock_guard<std::mutex> l(m_VerificationMutex);
				if (m_IsVerificationStopped || FindVerification (torrent)) return; // already requested
			}
			bool restart = !torrent->IsStopped ();
			if (restart) StopTorrent (torrent);
			QueueVerification (torrent, restart, false);
		});
		return true;
	}

	bool TorrentsTunnel::ReannounceTorrent (int id)
	{
		std::shared_ptr<Torrent> torrent;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			auto it = m_TorrentsByID.find (id);
			if (it == m_TorrentsByID.end ()) return false;
			torrent = it->second.lock ();
		}
		if (!torrent || torrent->IsStopped ()) return false;
		boost::asio::post (GetService (), [this, torrent]()
			{
				RequestTorrentTrackers (torrent, eTrackerAnnounceEventNone);
				if (m_DHT) m_DHT->GetPeersAndAnnounce (torrent);
			});
		return true;
	}

	void TorrentsTunnel::ReannounceAllTorrents ()
	{
		std::list<std::shared_ptr<Torrent> > torrentsToReannounce;
		{
			std::lock_guard<std::mutex> l(m_TorrentsMutex);
			for (const auto& it: m_Torrents)
				torrentsToReannounce.push_back (it.second);
		}
		boost::asio::post (GetService (), [this, torrentsToReannounce = std::move (torrentsToReannounce)]()
		{
			for (auto it: torrentsToReannounce) // TODO: announce with random intervals
			{
				RequestTorrentTrackers (it, eTrackerAnnounceEventNone);
				if (m_DHT) m_DHT->GetPeersAndAnnounce (it);
			}
		});
	}

	void TorrentsTunnel::UpdateTorrentInfo (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent || torrent->IsStopped ()) return;
		torrent->ParseInfo ();
		if (torrent->GetError () != eTorrentErrorNoError || torrent->GetName ().empty ())
		{
			LogPrint (eLogError, "TorrentsTunnel: Rejecting invalid torrent metadata");
			return;
		}
		torrent->SetFullPath (m_TorrentsDir/std::filesystem::path (torrent->GetName ()));
		boost::asio::post (GetDiskIOService (), [this, torrent]()
			{
				SaveTorrentFile (torrent);
				InitTorrentFiles (torrent);
				// delete magnet file
				auto filename = m_TorrentsDir/(torrent->GetInfoHash ().ToHexString () + ".magnet");
				if (std::filesystem::exists (filename))
					std::filesystem::remove (filename);
			});
	}

	void TorrentsTunnel::Accept ()
	{
		auto localDestination = GetLocalDestination ();
		if (localDestination)
		{
			if (!localDestination->IsAcceptingStreams ()) // set it as default if not set yet
				localDestination->AcceptStreams ([this](std::shared_ptr<i2p::stream::Stream> stream)
					{
						if (stream)
						{
							auto conn = std::make_shared<PeerConnection> (shared_from_this (), stream);
							AddHandler (conn);
							conn->ReceiveHandshake ();
						}
					});
		}
		else
			LogPrint (eLogError, "TorrentsTunnel: Local destination not set");
	}

	void TorrentsTunnel::RequestTorrentTrackers (std::shared_ptr<Torrent> torrent, TrackerAnnounceEvent event)
	{
		for (size_t i = 0; i < m_Trackers.size (); i++)
			RequestTracker (i, torrent, event);
	}

	bool TorrentsTunnel::RequestTracker (size_t trackerID, std::shared_ptr<Torrent> torrent, TrackerAnnounceEvent event)
	{
		if (!torrent || trackerID >= m_Trackers.size() ||
			(!std::get<1>(m_Trackers[trackerID]) && std::get<0>(m_Trackers[trackerID]).host != i2p::http::URL (torrent->GetAnnounce ()).host)) // not common tracker or with torrent's announce
			return false;
		i2p::http::URL reqURL = std::get<0>(m_Trackers[trackerID]);
		if (!reqURL.host.ends_with (".i2p"))
		{
			LogPrint (eLogWarning, "TorrentsTunnel: Non-I2P address ", reqURL.host, " for torrent ", torrent->GetName ());
			return false;
		}
		if (reqURL.schema == "udp")
		{
			auto ts = i2p::util::GetMonotonicMilliseconds ();
			auto& [announce, common, connectionID, expiration, fromPort] = m_Trackers[trackerID];
			if (connectionID && ts <= expiration)
				SendAnnounceToDatagramTracker (trackerID, connectionID, torrent, reqURL.host, reqURL.port, fromPort, event);
			else
			{
				if (!expiration || ts >= expiration) // don't connect if pending connection
				{
					connectionID = 0;
					expiration = ts + DATAGRAM_TRACKER_TRANSACTION_TIMEOUT;
					ConnectToDatagramTracker (trackerID, reqURL.host, reqURL.port);
				}
			}
			return true;
		}
		std::map<std::string, std::string> params;
		params.emplace ("info_hash", torrent->GetHexStringInfoHash ());
		params.emplace ("peer_id", m_PeerID);
		params.emplace ("ip", GetLocalDestination ()->GetIdentity ()->ToBase64 () + ".i2p");
		params.emplace ("port", std::to_string (TORRENT_PORT)); // 6881
		params.emplace ("compact", "1");
		params.emplace ("uploaded", std::to_string (torrent->GetUploaded ()));
		params.emplace ("downloaded", std::to_string (torrent->GetLength () - torrent->GetLeft ()));
		params.emplace ("left", torrent->GetLength () ? std::to_string (torrent->GetLeft ()): "1"); // phony 1 for magnet
		int numWant = 0;
		if (!torrent->IsComplete () && (event == eTrackerAnnounceEventNone || event == eTrackerAnnounceEventStarted))
			numWant = TRACKER_MAX_NUM_WANT;
		params.emplace ("numwant", std::to_string (numWant));
		if (event != eTrackerAnnounceEventNone)
			params.emplace ("event", TrackerAnnounceEventStr[event]);
		reqURL.create_query (params);

		auto req = std::make_shared<boost::beast::http::request<boost::beast::http::string_body> >(boost::beast::http::verb::get, reqURL.to_string (true), 11); // HTTP 1.1
		req->set (boost::beast::http::field::host, reqURL.host);
		req->set (boost::beast::http::field::user_agent, "I2PSocketEepGet");
		req->keep_alive (false); // Connection: close
		CreateStream ([this, req, torrent, trackerID](std::shared_ptr<i2p::stream::Stream> stream)
			{
				if (stream)
				{
					auto httpStream = std::make_shared<i2p::client::BoostAsyncStream>(stream);
					boost::beast::http::async_write (*httpStream, *req,
						std::bind (&TorrentsTunnel::TrackerRequestSent, this, std::placeholders::_1,
							std::placeholders::_2, httpStream, torrent, req, trackerID));
				}
			}, reqURL.host, reqURL.port);
		return true;
	}

	void TorrentsTunnel::TrackerRequestSent (const boost::beast::error_code& ecode, size_t bytes_transferred,
		std::shared_ptr<i2p::client::BoostAsyncStream> httpStream, std::shared_ptr<Torrent> torrent,
		std::shared_ptr<boost::beast::http::request<boost::beast::http::string_body> > req, size_t trackerID)
	{
		if (!ecode)
		{
			// receive
			auto buf = std::make_shared<boost::beast::flat_buffer> ();
			auto res = std::make_shared<boost::beast::http::response<boost::beast::http::string_body> >();
			boost::beast::http::async_read (*httpStream, *buf, *res,
				[this, httpStream, torrent, buf, res, trackerID](const boost::beast::error_code& ecode, size_t bytes_transferred)
				{
					httpStream->GetStream ()->AsyncClose ();
					if (!ecode)
					{
						if (res->result () == boost::beast::http::status::ok)
						{
							torrent->ParseTrackerResponse (trackerID, res->body ());
							ConnectToPeers (torrent, trackerID);
						}
						else
							LogPrint (eLogWarning, "TorrentsTunnel: Tracker ", trackerID, " response code ", res->result_int());
					}
				});
		}
	}

	void TorrentsTunnel::ConnectToPeer (std::shared_ptr<Torrent> torrent, const i2p::data::IdentHash& peer,
		PeerConnectionOrigin origin)
	{
		if (!torrent || torrent->IsConnectedToPeer (peer)) return;
		LogPrint (eLogDebug, "TorrentsTunnel: Connecting to peer ", peer.ToBase32 () + ".b32.i2p");
		if (peer == GetLocalDestination ()->GetIdentHash ())
		{
			LogPrint (eLogInfo, "TorrentsTunnel: Can't connect to self");
			return;
		}
		CreateStream ([this, torrent, peer, origin](std::shared_ptr<i2p::stream::Stream> stream)
			{
				if (stream)
				{
					LogPrint (eLogDebug, "TorrentsTunnel: Connected to peer ", peer.ToBase32 () + ".b32.i2p");
					auto connection = std::make_shared<PeerConnection>(shared_from_this (), stream, torrent, origin);
					AddHandler (connection);
					connection->Connect ();
				}
				else
					LogPrint (eLogInfo, "TorrentsTunnel: Can't connect to peer ", peer.ToBase32 () + ".b32.i2p");
			}, std::make_shared<i2p::client::Address>(peer), TORRENT_PORT);
	}

	size_t TorrentsTunnel::ConnectToPeers (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent || torrent->IsComplete ()) return 0;
		auto peersToConnect = torrent->GetNonConnectedPeers (); // from trackers
		if (!peersToConnect.empty ())
		{
			for (const auto& it: peersToConnect)
				ConnectToPeer (torrent, it, ePeerConnectionOriginTracker);
		}
		return peersToConnect.size ();
	}

	size_t TorrentsTunnel::ConnectToPeers (std::shared_ptr<Torrent> torrent, size_t trackerID)
	{
		if (!torrent || torrent->IsComplete ()) return 0;
		int numPeersToConnect = 0;
		auto peersToConnect = torrent->GetNonConnectedPeers (trackerID);
		if (!peersToConnect.empty ())
		{
			for (const auto& it: peersToConnect)
			{
				ConnectToPeer (torrent, it, ePeerConnectionOriginTracker);
				numPeersToConnect++;
				if (numPeersToConnect >= MAX_NUM_PEERS_TO_CONNECT) break;
			}
		}
		return numPeersToConnect;
	}

	void TorrentsTunnel::ConnectToNewPeers (std::shared_ptr<Torrent> torrent,
		std::unordered_set<i2p::data::IdentHash>& newPeers, PeerConnectionOrigin origin)
	{
		if (!torrent || torrent->IsComplete ()) return;
		if (!newPeers.empty ())
		{
			int numPeersToConnect = 0;
			for (const auto& it: newPeers)
				if (!torrent->IsConnectedToPeer (it))
				{
					ConnectToPeer (torrent, it, origin);
					numPeersToConnect++;
					if (numPeersToConnect >= MAX_NUM_PEERS_TO_CONNECT) break;
				}
		}
	}

	void TorrentsTunnel::ScheduleTrackerRequestsCheck ()
	{
		m_TrackerRequestsCheckTimer.expires_after (std::chrono::milliseconds(TRACKER_REQUESTS_CHECK_TIMEOUT));
		m_TrackerRequestsCheckTimer.async_wait (std::bind (&TorrentsTunnel::HandleTrackerRequestsCheckTimer,
			this, std::placeholders::_1));
	}

	void TorrentsTunnel::HandleTrackerRequestsCheckTimer (const boost::system::error_code& ecode)
	{
		if (ecode != boost::asio::error::operation_aborted)
		{
			auto ts = i2p::util::GetMonotonicMilliseconds ();
			if (!m_DatragramTrackerTransactions.empty ())
			{
				// cleanup  expired transactions
				auto it = m_DatragramTrackerTransactions.begin ();
				while (it != m_DatragramTrackerTransactions.end ())
				{
					if (ts > std::get<3>(it->second) + DATAGRAM_TRACKER_TRANSACTION_TIMEOUT)
						it = m_DatragramTrackerTransactions.erase (it);
					else
						it++;
				}
			}
			auto torrents = GetTorrents ();
			for (const auto& torrent: torrents)
			{
				if (!torrent->IsStopped ())
				{
					for (size_t i = 0; i < m_Trackers.size (); i++)
					{
						if (!torrent->GetNextTrackerRequestTime (i) &&  // first time
							(std::get<1>(m_Trackers[i]) || torrent->GetAnnounceTrackerID () == (int)i))
						{
							auto initialInterval = GetLocalDestination ()->GetRng()() %
								(TRACKER_INITIAL_REQUEST_INTERVAL_VARIANCE*(torrents.size ()/TRACKER_INITIAL_REQUEST_BATCH_SIZE + 1));
							if (initialInterval <= TRACKER_REQUESTS_CHECK_TIMEOUT) initialInterval = 0; // request immeditely
							torrent->SetNextTrackerRequestTime (i, ts + initialInterval);
						}
						if (ts >= torrent->GetNextTrackerRequestTime (i))
						{
							if (i2p::util::GetSecondsSinceEpoch () > torrent->GetLastTrackerUpdateTime (i) + 2*torrent->GetInterval (i)/1000 && torrent->GetTrackerError (i).empty ())
							{
								torrent->SetTrackerError (i, "No response");
								torrent->SetInterval (i, MIN_TRACKER_REQUESTS_INTERVAL); // try again shortly
							}
							if (RequestTracker (i, torrent, eTrackerAnnounceEventNone))
							{
								auto nextInterval = torrent->GetInterval (i) + GetLocalDestination ()->GetRng()() % TRACKER_REQUESTS_INTERVAL_VARIANCE;
								torrent->SetNextTrackerRequestTime (i, ts + nextInterval);
							}
						}
					}
					if (SupportsDHT ())
					{
						uint64_t nextUpdateTime = torrent->GetNextDHTUpdateTime ()*1000;
						if (nextUpdateTime)
						{
							if (ts >= nextUpdateTime)
							{
								if (m_DHT) m_DHT->GetPeersAndAnnounce (torrent);
								if (torrent->GetLastDHTAnnounceTime ())
									torrent->SetNextDHTUpdateTime (ts/1000 + DHT_TORRENT_UPDATE_INTERVAL +
										GetLocalDestination ()->GetRng()() % DHT_TORRENT_UPDATE_INTERVAL_VARIANCE);
								else
									torrent->SetNextDHTUpdateTime (ts/1000 + DHT_TORRENT_INITIAL_UPDATE_INTERVAL +
										GetLocalDestination ()->GetRng()() % DHT_TORRENT_INITIAL_UPDATE_INTERVAL_VARIANCE);
							}
						}
						else
							torrent->SetNextDHTUpdateTime (ts/1000 + DHT_TORRENT_INITIAL_UPDATE_INTERVAL +
								GetLocalDestination ()->GetRng()() % DHT_TORRENT_INITIAL_UPDATE_INTERVAL_VARIANCE);
					}
				}
			}
			ScheduleTrackerRequestsCheck ();
		}
	}

	void TorrentsTunnel::ScheduleKeepAliveCheck ()
	{
		m_KeepAliveCheckTimer.expires_after (std::chrono::seconds(PEER_KEEP_ALIVE_CHECK_INTERVAL));
		m_KeepAliveCheckTimer.async_wait (std::bind (&TorrentsTunnel::HandleKeepAliveCheckTimer,
			this, std::placeholders::_1));
	}

	void TorrentsTunnel::HandleKeepAliveCheckTimer (const boost::system::error_code& ecode)
	{
		if (ecode != boost::asio::error::operation_aborted)
		{
			auto ts = i2p::util::GetMonotonicSeconds ();
			IterateHandlers ([ts](std::shared_ptr<i2p::client::I2PServiceHandler> handler)
				{
					if (handler)
						std::static_pointer_cast<PeerConnection>(handler)->CheckKeepAlive (ts);
				});
			ScheduleKeepAliveCheck ();
		}
	}

	void TorrentsTunnel::ScheduleReconnectCheck ()
	{
		m_ReconnectCheckTimer.cancel ();
		m_ReconnectCheckTimer.expires_after (std::chrono::seconds(RECONNECT_CHECK_INTERVAL));
		m_ReconnectCheckTimer.async_wait (std::bind (&TorrentsTunnel::HandleReconnectCheckTimer,
			this, std::placeholders::_1));
	}

	void TorrentsTunnel::HandleReconnectCheckTimer (const boost::system::error_code& ecode)
	{
		if (ecode != boost::asio::error::operation_aborted)
		{
			auto ts = i2p::util::GetMonotonicSeconds ();
			for (const auto& torrent: GetTorrents ())
				if (ts > torrent->GetNextReconnectTime ())
				{
					if (!torrent->IsComplete () && !torrent->IsStopped ())
					{
						auto numPeers = ConnectToPeers (torrent);
						if (numPeers)
							LogPrint (eLogDebug, "TorrentsTunnel: Reconnecting to ", numPeers, " peers");
					}
					torrent->SetNextReconnectTime (ts + RECONNECT_INTERVAL + GetLocalDestination ()->GetRng ()() % RECONNECT_INTERVAL_VARIANCE);
				}

			ScheduleReconnectCheck ();
		}
	}

	void TorrentsTunnel::ScheduleStatusUpdate ()
	{
		m_TorrentsStatusUpdateTimer.cancel ();
		m_TorrentsStatusUpdateTimer.expires_after (std::chrono::seconds(TORRENTS_STATUS_UPDATE_CHECK_INTERVAL));
		m_TorrentsStatusUpdateTimer.async_wait (std::bind (&TorrentsTunnel::HandleTorrentsStatusUpdateTimer,
			this, std::placeholders::_1));
	}

	void TorrentsTunnel::HandleTorrentsStatusUpdateTimer (const boost::system::error_code& ecode)
	{
		if (ecode != boost::asio::error::operation_aborted)
		{
			auto ts = i2p::util::GetMonotonicSeconds ();
			for (const auto& torrent: GetTorrents ())
				if (ts > torrent->GetNextUpdateStatusTime ())
				{
					if (!torrent->IsStopped () && torrent->GetError () != eTorrentErrorNoError)
						StopTorrent (torrent); // I/O error, also while seeding
					else if (!torrent->IsStopped () && (torrent->IsActive () || !torrent->IsComplete ()))
					{
						if (torrent->UpdateStatus (ts))
						{
							if (!torrent->IsComplete ())
								VerifyAndCompleteTorrent (torrent);
						}
						else
							UpdatePeersPerPiece (torrent);
					}
					else
						torrent->ReleaseInactivePieces (ts); // stopped or idle complete torrent
					boost::asio::post (GetDiskIOService (), [torrent, ts]()
					{
						for (auto it: torrent->GetFiles ())
							if (ts > it->GetLastAccessTime () + TORRENT_FILE_INACTIVITY_TIMEOUT)
								it->Close ();
					});
					torrent->SetNextUpdateStatusTime (ts + TORRENTS_STATUS_UPDATE_INTERVAL + GetLocalDestination ()->GetRng ()() % TORRENTS_STATUS_UPDATE_INTERVAL_VARIANCE);
				}
			ScheduleStatusUpdate ();
		}
	}

	void TorrentsTunnel::UpdatePeersPerPiece (std::shared_ptr<Torrent> torrent)
	{
		if (!torrent) return;
		torrent->StartCountingPeers ();
		IterateHandlers ([torrent](std::shared_ptr<i2p::client::I2PServiceHandler> handler)
			{
				if (handler)
				{
					auto conn = std::static_pointer_cast<PeerConnection>(handler);
					if (conn->GetTorrent () == torrent)
						torrent->ApplyPeerRemoteBitfield (conn->GetRemoteBitfield ());
				}
			});
	}

	void TorrentsTunnel::HandleRecvFromI2PRaw (uint16_t fromPort, uint16_t toPort, const uint8_t * buf, size_t len)
	{
		if (m_DHT && toPort == m_DHT->GetRPort ())
		{
			m_DHT->HandleRawDatagram (buf, len);
			return;
		}
		// response from tracker
		if (len < 8) return;
		uint32_t action = bufbe32toh (buf);
		switch (action)
		{
			case eDatagramTrackerActionConnect:
				HandleConnectResponse (buf + 4, len - 4);
			break;
			case eDatagramTrackerActionAnnounce:
				HandleAnnounceResponse (buf + 4, len - 4);
			break;
			case eDatagramTrackerActionError:
				HandleErrorResponse (buf + 4, len - 4);
			break;
			default:
				LogPrint (eLogInfo, "TorrentsTunnel: Unexpected action ", action, " from tracker");
		}
	}

	void TorrentsTunnel::HandleErrorResponse (const uint8_t * buf, size_t len)
	{
		uint32_t transactionID = bufbe32toh (buf);
		LogPrint (eLogDebug, "TorrentsTunnel: Datagram tracker action error response ", transactionID);
		auto it = m_DatragramTrackerTransactions.find (transactionID);
		if (it == m_DatragramTrackerTransactions.end ())
		{
			LogPrint (eLogInfo, "TorrentsTunnel: Datagram tracker transaction ", transactionID, " not found");
			return;
		}
		std::string_view error ((const char *)(buf + 4), len - 4);
		LogPrint (eLogInfo, "TorrentsTunnel: Datagram tracker error response: ", error);
		auto [trackerID, fromPort, torrent, ts] = it->second;
		if (!torrent.expired ()) // response to announce
			torrent.lock ()->SetTrackerError (trackerID, error);
		m_DatragramTrackerTransactions.erase (it);
	}

	void TorrentsTunnel::ConnectToDatagramTracker (size_t trackerID, std::string_view dest, uint16_t port)
	{
		LogPrint (eLogDebug, "TorrentsTunnel: Connecting to datagram tracker ", dest, ":", port);
		auto address = i2p::client::context.GetAddressBook ().GetAddress (dest);
		if (address && address->IsIdentHash ())
		{
			auto localDestination = GetLocalDestination ();
			auto dgramDest = localDestination->GetDatagramDestination ();
			if (dgramDest)
			{
				uint8_t connectRequest[16];
				htobe64buf (connectRequest, 0x41727101980); // protocol_id
				htobe32buf (connectRequest + 8, eDatagramTrackerActionConnect); // action
				uint32_t transactionID = localDestination->GetRng()();
				htobe32buf (connectRequest + 12, transactionID); // transactionID
				uint16_t fromPort = localDestination->GetRng()() % 1000 + 6000;
				if (m_DHT && fromPort == m_DHT->GetRPort ()) fromPort++;
				auto session = dgramDest->GetSession (address->identHash);
				if (session)
				{
					m_DatragramTrackerTransactions.emplace (transactionID, std::make_tuple (
						trackerID, fromPort, std::shared_ptr<Torrent>(nullptr), i2p::util::GetMonotonicMilliseconds ()));
					session->SetVersion (i2p::datagram::eDatagramV2); // send datagram2
					dgramDest->SendDatagram (session, connectRequest, 16, fromPort, port);
					dgramDest->FlushSendQueue (session);
				}
				else
					LogPrint (eLogInfo, "TorrentsTunnel: Can't obtain datagram session to ", dest);
			}
			else
				LogPrint (eLogError, "TorrentsTunnel: Datagram destination is not avaliable");
		}
		else
			LogPrint (eLogInfo, "TorrentsTunnel: Tracker not found: ", dest);
	}

	void TorrentsTunnel::HandleConnectResponse (const uint8_t * buf, size_t len)
	{
		if (len < 12)
		{
			LogPrint (eLogInfo, "TorrentsTunnel: Unexpected connect response length ", len + 4);
			return;
		}
		uint32_t transactionID = bufbe32toh (buf);
		LogPrint (eLogDebug, "TorrentsTunnel: Datagram tracker action connect response ", transactionID);
		auto it = m_DatragramTrackerTransactions.find (transactionID);
		if (it == m_DatragramTrackerTransactions.end ())
		{
			LogPrint (eLogInfo, "TorrentsTunnel: Datagram tracker transaction ", transactionID, " not found");
			return;
		}
		uint64_t connectionID = bufbe64toh (buf + 4);
		int lifetime = DATAGRAM_TRACKER_CONNECTION_EXPIRATION;
		if (len >= 14)
		{
			lifetime = std::max (bufbe16toh (buf + 12)*1000, DATAGRAM_TRACKER_CONNECTION_EXPIRATION);
			LogPrint (eLogDebug, "TorrentsTunnel: Datagram tracker connection lifetime set to ", lifetime/1000, " seconds");
		}
		auto [trackerID, fromPort, torrent, ts] = it->second;
		if (trackerID < m_Trackers.size ())
		{
			auto& [announce, common, connID, connExpiration, connFromPort] = m_Trackers[trackerID];
			connID = connectionID;
			connExpiration = i2p::util::GetMonotonicMilliseconds () + lifetime;
			connFromPort = fromPort;
		}
		m_DatragramTrackerTransactions.erase (it);
	}

	void TorrentsTunnel::SendAnnounceToDatagramTracker (size_t trackerID, uint64_t connectionID,
		std::shared_ptr<Torrent> torrent, std::string_view dest, uint16_t port,
		uint16_t fromPort, TrackerAnnounceEvent event)
	{
		LogPrint (eLogDebug, "TorrentsTunnel: Sending announce to datagram tracker ", dest, ":", port);
		auto address = i2p::client::context.GetAddressBook ().GetAddress (dest);
		if (address && address->IsIdentHash ())
		{
			auto localDestination = GetLocalDestination ();
			auto dgramDest = localDestination->GetDatagramDestination ();
			if (dgramDest)
			{
				uint8_t announce[98];
				htobe64buf (announce, connectionID); // connection_id
				htobe32buf (announce + 8, eDatagramTrackerActionAnnounce); // action
				uint32_t transactionID = localDestination->GetRng()();
				htobe32buf (announce + 12, transactionID); // transaction_id
				memcpy (announce + 16, torrent->GetInfoHash ().data (), 20); // info_hash
				memcpy (announce + 36, m_PeerID.data (), 20); // peer_id
				auto left = torrent->GetLeft ();
				htobe64buf (announce + 56, torrent->GetLength () - left); // downloaded
				htobe64buf (announce + 64, torrent->GetLength () ? left : 1); // left, phony 1 for magnet
				htobe64buf (announce + 72, torrent->GetUploaded ()); // uploaded
				htobe32buf (announce + 80, event); // event
				htobe32buf (announce + 84, 0); // IP address 0:not used
				htobe32buf (announce + 88, 0); // key, ignored
				int numWant = 0;
				if (!torrent->IsComplete () && (event == eTrackerAnnounceEventNone || event == eTrackerAnnounceEventStarted))
					numWant = TRACKER_MAX_NUM_WANT;
				htobe32buf (announce + 92, numWant); // num_want
				htobe16buf (announce + 96, fromPort); // from port
				auto session = dgramDest->GetSession (address->identHash);
				if (session)
				{
					m_DatragramTrackerTransactions.emplace (transactionID, std::make_tuple (
						trackerID, fromPort, torrent, i2p::util::GetMonotonicMilliseconds ()));
					session->SetVersion (i2p::datagram::eDatagramV3); // send datagram3
					dgramDest->SendDatagram (session, announce, 98, fromPort, port);
					dgramDest->FlushSendQueue (session);
				}
				else
					LogPrint (eLogInfo, "TorrentsTunnel: Can't obtain datagram session");
			}
		}
		else
			LogPrint (eLogInfo, "TorrentsTunnel: Tracker not found: ", dest);
	}

	void TorrentsTunnel::HandleAnnounceResponse (const uint8_t * buf, size_t len)
	{
		if (len < 16)
		{
			LogPrint (eLogInfo, "TorrentsTunnel: Unexpected announce response length ", len + 4);
			return;
		}
		uint32_t transactionID = bufbe32toh (buf);
		LogPrint (eLogDebug, "TorrentsTunnel: Datagram tracker action announce response ", transactionID);
		auto it = m_DatragramTrackerTransactions.find (transactionID);
		if (it == m_DatragramTrackerTransactions.end ())
		{
			LogPrint (eLogInfo, "TorrentsTunnel: Datagram tracker transaction ", transactionID, " not found");
			return;
		}
		auto [trackerID, fromPort, torrent, ts] = it->second;
		if (!torrent.expired ())
		{
			uint32_t interval = bufbe32toh (buf + 4);
			uint32_t leechers = bufbe32toh (buf + 8);
			uint32_t seeders = bufbe32toh (buf + 12);
			torrent.lock ()->HandleDatagramTrackerResponse (trackerID, interval, buf + 16, len - 16, seeders, leechers);
		}
		m_DatragramTrackerTransactions.erase (it);
	}

	int TorrentsTunnel::AddTracker (std::string_view announce, bool isCommon)
	{
		if (announce.empty ()) return -1;
		i2p::http::URL reqURL (announce);
		if (!reqURL.host.ends_with (".i2p"))
		{
			LogPrint (eLogInfo, "TorrentsTunnel: Non-I2P address ", reqURL.host, " in tracker announce");
			return -1;
		}
		auto reqAddr = i2p::client::context.GetAddressBook ().GetAddress (reqURL.host);
		if (reqAddr)
		{
			auto it = std::find_if (m_Trackers.begin (), m_Trackers.end (),
				[host = std::string_view (reqURL.host), reqAddr](const TrackerInfo& tracker)
				{
					const auto& url = std::get<0>(tracker);
					if (url.host == host) return true;
					auto addr = i2p::client::context.GetAddressBook ().GetAddress (url.host);
					if (!addr) return false;
					return *addr == *reqAddr;
				});
			if (it != m_Trackers.end ()) // existing
				return it - m_Trackers.begin();
		}

		m_Trackers.emplace_back (TrackerInfo{ announce, isCommon, 0, 0, 0 });
		return m_Trackers.size () - 1;
	}

	void TorrentsTunnel::SendDHTPingQuery (const i2p::data::IdentHash& toIdent, uint16_t toPort)
	{
		boost::asio::post (GetService (), [this, toIdent, toPort]()
			{
				if (m_DHT) m_DHT->SendPingQuery (toIdent, toPort);
			});
	}

	void TorrentsTunnel::StartDHT ()
	{
		boost::asio::post (GetService (), [this]()
		{
			if (!m_DHT)
			{
				m_DHT = std::make_unique<TorrentsDHT>(*this, TORRENT_PORT + (GetLocalDestination () ?
					GetLocalDestination ()->GetRng()() % (65535 - TORRENT_PORT - 1) : 1), m_DHTFileName);
				m_DHT->Start ();
			}
		});
	}

	void TorrentsTunnel::StopDHT ()
	{
		boost::asio::post (GetService (), [this]()
		{
			if (m_DHT)
			{
				m_DHT->Stop ();
				m_DHT = nullptr;
			}
		});
	}

	void TorrentsTunnel::QueueVerification (std::shared_ptr<Torrent> torrent, bool restart, bool isFinalCheck)
	{
		if (!torrent) return;
		std::lock_guard<std::mutex> l(m_VerificationMutex);
		if (m_IsVerificationStopped || FindVerification (torrent)) return;
		torrent->SetQueuedToVerify (true);
		m_VerificationQueue.push_back (std::make_shared<Verification>(Verification{ torrent, restart, isFinalCheck, false, false, {} }));
		if (!m_CurrentVerification)
			StartNextVerification ();
	}

	std::shared_ptr<TorrentsTunnel::Verification> TorrentsTunnel::FindVerification (std::shared_ptr<Torrent> torrent) const
	{
		if (m_CurrentVerification && m_CurrentVerification->torrent == torrent && !m_CurrentVerification->cancelled)
			return m_CurrentVerification;
		for (const auto& it: m_VerificationQueue)
			if (it->torrent == torrent) return it;
		return nullptr;
	}

	void TorrentsTunnel::StartNextVerification ()
	{
		m_CurrentVerification = nullptr;
		if (m_VerificationQueue.empty ()) return;
		m_CurrentVerification = m_VerificationQueue.front ();
		m_VerificationQueue.pop_front ();
		m_CurrentVerification->torrent->SetVerifying (true);
		m_CurrentVerification->torrent->SetQueuedToVerify (false);
		// we start verification from disk I/O thread to make sure all pending pieces get written
		boost::asio::post (GetDiskIOService (), [this, verification = m_CurrentVerification]()
			{
				RunVerification (verification);
			});
	}

	void TorrentsTunnel::RunVerification (std::shared_ptr<Verification> verification)
	{
		{
			std::lock_guard<std::mutex> l(m_VerificationMutex);
			if (m_IsVerificationStopped || verification != m_CurrentVerification) return;
			if (verification->isFinalCheck && verification->torrent->IsComplete ())
				verification->cancelled = true; // was completed in the meantime
			if (!verification->cancelled)
			{
				try
				{
					m_VerifyingTorrent = std::async (std::launch::async, [this, verification]()
						{
							bool success = false;
							try
							{
								success = verification->torrent->Verify (verification->damagedPieces);
								if (!success && !verification->torrent->HasReadableFiles ())
									verification->filesFailed = true;
							}
							catch (const std::exception& ex)
							{
								LogPrint (eLogError, "TorrentsTunnel: Verification exception: ", ex.what ());
							}
							PostVerificationComplete (verification, success);
						});
					return;
				}
				catch (const std::system_error& ex)
				{
					LogPrint (eLogError, "TorrentsTunnel: Can't start verification: ", ex.what ());
				}
			}
		}
		PostVerificationComplete (verification, false);
	}

	void TorrentsTunnel::PostVerificationComplete (std::shared_ptr<Verification> verification, bool success)
	{
		std::lock_guard<std::mutex> l(m_VerificationMutex);
		if (m_IsVerificationStopped) return;
		boost::asio::post (GetService (), [tunnel = weak_from_this (), verification, success]()
			{
				auto s = std::static_pointer_cast<TorrentsTunnel>(tunnel.lock ());
				if (s) s->VerificationComplete (verification, success);
			});
	}

	void TorrentsTunnel::VerificationComplete (std::shared_ptr<Verification> verification, bool success)
	{
		auto torrent = verification->torrent;
		{
			std::lock_guard<std::mutex> l(m_VerificationMutex);
			if (m_IsVerificationStopped || verification != m_CurrentVerification) return;
			if (m_VerifyingTorrent.valid ())
				m_VerifyingTorrent.get (); // about to return
			if (!verification->cancelled && !verification->filesFailed && !verification->damagedPieces.empty ())
			{
				LogPrint (eLogWarning, "TorrentsTunnel: ", verification->damagedPieces.size (), " damaged pieces found in ", torrent->GetName ());
				for (auto it: verification->damagedPieces)
					torrent->GetPiece (it).InvalidateAllBlocks ();
				verification->damagedPieces.clear ();
				if (torrent->IsComplete ())
				{
					if (torrent->HasPaddings ()) torrent->SetPaddingBlocks ();
					// not complete anymore, we get back here after that
					boost::asio::post (GetDiskIOService (), [this, verification]()
						{
							ResetCompleteTorrent (verification);
						});
					return;
				}
			}
			torrent->SetVerifying (false);
			StartNextVerification ();
			if (verification->cancelled) return;
		}
		if (verification->filesFailed)
		{
			// e.g. disk is not mounted. Don't download everything again
			LogPrint (eLogError, "TorrentsTunnel: Can't access files of ", torrent->GetName ());
			torrent->SetError (eTorrentErrorFilesystemError);
			return;
		}
		LogPrint (success ? eLogInfo : eLogWarning, "TorrentsTunnel: Torrent verification ",
			success ? "succeeded " : "failed ", torrent->GetName ());
		if (verification->isFinalCheck)
		{
			if (success)
				CompleteTorrent (torrent);
			else
			{
				// we must close connections to send new bitfield
				auto connections = torrent->GetConnections ();
				for (auto it: connections)
					it->Close ();
			}
		}
		else if (verification->restart)
			StartTorrent (torrent);
	}

	void TorrentsTunnel::ResetCompleteTorrent (std::shared_ptr<Verification> verification)
	{
		auto torrent = verification->torrent;
		bool removed;
		{
			std::lock_guard<std::mutex> l(m_VerificationMutex);
			if (m_IsVerificationStopped) return;
			removed = FindTorrent (torrent->GetInfoHash ()) != torrent;
		}
		if (!removed && !torrent->SetIncomplete ())
			verification->filesFailed = true;
		PostVerificationComplete (verification, false);
	}

	void TorrentsTunnel::CancelVerification (std::shared_ptr<Torrent> torrent)
	{
		std::lock_guard<std::mutex> l(m_VerificationMutex);
		auto verification = FindVerification (torrent);
		if (!verification) return;
		verification->cancelled = true;
		if (verification == m_CurrentVerification)
		{
			// the next one starts when Verify returns
			torrent->CancelVerification ();
			torrent->SetVerifying (false);
		}
		else
		{
			m_VerificationQueue.remove (verification);
			torrent->SetQueuedToVerify (false);
		}
	}

	void TorrentsTunnel::StopVerification ()
	{
		std::future<void> verifyingTorrent;
		{
			std::lock_guard<std::mutex> l(m_VerificationMutex);
			m_IsVerificationStopped = true;
			for (const auto& it: m_VerificationQueue)
				it->torrent->SetQueuedToVerify (false);
			m_VerificationQueue.clear ();
			if (m_CurrentVerification)
			{
				m_CurrentVerification->torrent->CancelVerification ();
				m_CurrentVerification->torrent->SetVerifying (false);
				m_CurrentVerification = nullptr;
			}
			verifyingTorrent = std::move (m_VerifyingTorrent);
		}
		if (verifyingTorrent.valid ())
			verifyingTorrent.wait ();
	}
}
}

#endif // NO_TORRENTS
