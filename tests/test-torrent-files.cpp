// Files without content are valid in a torrent, and must not disturb the other files
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>
#include "Torrents.h"

using namespace i2p::torrents;

#define CHECK(cond) \
	if (!(cond)) \
	{ \
		fprintf (stderr, "line %d: %s\n", __LINE__, #cond); \
		std::exit (1); \
	}

struct File
{
	std::string name, length; // length as in torrent, no length if empty
};

static std::string Str (const std::string& s) { return std::to_string (s.length ()) + ":" + s; }

static std::shared_ptr<Torrent> CreateTorrent (const std::vector<File>& files, size_t numPieces, int pieceLength)
{
	std::string info = "d" + Str ("files") + "l";
	for (const auto& it: files)
		info += "d" + (it.length.empty () ? "" : Str ("length") + "i" + it.length + "e") +
			Str ("path") + "l" + Str (it.name) + "ee";
	info += "e" + Str ("name") + Str ("test") + Str ("piece length") + "i" + std::to_string (pieceLength) + "e" +
		Str ("pieces") + Str (std::string (numPieces*20, 'x')) + "e";
	return std::make_shared<Torrent> ("d" + Str ("info") + info + "e");
}

static bool IsAccepted (std::shared_ptr<Torrent> torrent)
{
	return torrent->IsValid () && torrent->GetError () == eTorrentErrorNoError;
}

int main ()
{
	const int P = 16384;
	const std::string p = std::to_string (P);

	// still rejected: no length, negative length, no content at all
	CHECK (!IsAccepted (CreateTorrent ({ {"a", p}, {"b", ""} }, 1, P)));
	CHECK (!IsAccepted (CreateTorrent ({ {"a", p}, {"b", "-1"} }, 1, P)));
	CHECK (!IsAccepted (CreateTorrent ({ {"a", "0"}, {"b", "0"} }, 0, P)));

	// empty files first, inside of a piece, between pieces and last
	auto torrent = CreateTorrent ({ {"e1", "0"}, {"a", "10000"}, {"e2", "0"}, {"b", "6384"}, {"e3", "0"},
		{"c", "20000"}, {"e4", "0"}, {"e5", "0"} }, 3, P);
	CHECK (IsAccepted (torrent));
	CHECK (torrent->GetFiles ().size () == 8);

	// every byte of every piece belongs to a file, and no fragment is empty
	const std::vector<std::vector<std::pair<std::string, size_t> > > expected =
		{ { {"a", 10000}, {"b", 6384} }, { {"c", 16384} }, { {"c", 3616} } };
	for (size_t i = 0; i < expected.size (); i++)
	{
		auto fragments = torrent->GetPieceFileFragments (i);
		CHECK (fragments.size () == expected[i].size ());
		size_t offset = 0;
		for (size_t j = 0; j < fragments.size (); j++)
		{
			CHECK (fragments[j].file->GetFullFilePath ().filename () == expected[i][j].first);
			CHECK (fragments[j].fragmentSize == expected[i][j].second);
			CHECK (fragments[j].fragmentOffset == offset);
			offset += fragments[j].fragmentSize;
		}
	}

	// one value per file, otherwise the RPC reports them for the wrong files
	CHECK ((torrent->GetFilesCompleted () == std::vector<size_t> { 0, 0, 0, 0, 0, 0, 0, 0 }));
	torrent->SetComplete ();
	CHECK ((torrent->GetFilesCompleted () == std::vector<size_t> { 0, 10000, 0, 6384, 0, 20000, 0, 0 }));

	// an empty file is created with its directories, existing files are not touched
	auto dir = std::filesystem::temp_directory_path () / ("i2pd-test-torrent-files-" + std::to_string (std::random_device{}()));
	TorrentFile empty (dir / "sub" / "empty", 0), notEmpty (dir / "sub" / "a", 5);
	CHECK (empty.CreateIfEmpty ());
	CHECK (std::filesystem::is_regular_file (dir / "sub" / "empty"));
	CHECK (notEmpty.CreateIfEmpty ());
	CHECK (!std::filesystem::exists (dir / "sub" / "a"));
	std::ofstream (dir / "sub" / "empty") << "content";
	CHECK (empty.CreateIfEmpty ());
	CHECK (std::filesystem::file_size (dir / "sub" / "empty") == 7);
	std::filesystem::remove_all (dir);

	return 0;
}
