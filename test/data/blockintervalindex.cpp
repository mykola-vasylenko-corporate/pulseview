/*
 * This file is part of the PulseView project.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <http://www.gnu.org/licenses/>.
 */

#include <vector>

#include <boost/test/unit_test.hpp>

#include "pv/data/decode/blockintervalindex.hpp"

using std::vector;
using pv::data::decode::BlockIntervalIndex;

BOOST_AUTO_TEST_SUITE(BlockIntervalIndexTest)

BOOST_AUTO_TEST_CASE(EmptyIndex)
{
	BlockIntervalIndex idx;
	vector<size_t> r;
	idx.query(0, 100, 0, r);
	BOOST_CHECK(r.empty());

	idx.resize(10);
	idx.query(0, 9, 0, r);
	BOOST_CHECK(r.empty());
	BOOST_CHECK(idx.empty_at(3));
}

BOOST_AUTO_TEST_CASE(LongAnnotationReachesLaterViewport)
{
	// Block 1 holds an annotation ending at sample 5000, block 3 one ending at 300
	BlockIntervalIndex idx;
	idx.extend(1, 5000);
	idx.extend(3, 300);
	idx.extend(4, 450);

	// Viewport starting at 1000: only block 1 still overlaps, block 4 is out of range
	vector<size_t> r;
	idx.query(3, 1000, r);
	BOOST_REQUIRE_EQUAL(r.size(), 1u);
	BOOST_CHECK_EQUAL(r[0], 1u);

	// Inclusive end match, ascending order
	r.clear();
	idx.query(0, 4, 300, r);
	BOOST_REQUIRE_EQUAL(r.size(), 3u);
	BOOST_CHECK_EQUAL(r[0], 1u);
	BOOST_CHECK_EQUAL(r[1], 3u);
	BOOST_CHECK_EQUAL(r[2], 4u);

	// Lower index bound
	r.clear();
	idx.query(2, 4, 0, r);
	BOOST_REQUIRE_EQUAL(r.size(), 2u);
	BOOST_CHECK_EQUAL(r[0], 3u);

	BOOST_CHECK_EQUAL(idx.max_end(1), 5000u);
	idx.extend(1, 10);  // Must not shrink
	BOOST_CHECK_EQUAL(idx.max_end(1), 5000u);
}

BOOST_AUTO_TEST_CASE(GrowthPreservesEntries)
{
	BlockIntervalIndex idx;
	idx.extend(0, 0);  // Zero end sample must still count as non-empty
	idx.extend(7, 70);
	idx.extend(1000, 10000);  // Forces several rebuilds
	BOOST_CHECK_EQUAL(idx.size(), 1001u);

	vector<size_t> r;
	idx.query(0, 5000, 0, r);
	BOOST_REQUIRE_EQUAL(r.size(), 3u);
	BOOST_CHECK_EQUAL(r[0], 0u);
	BOOST_CHECK_EQUAL(r[1], 7u);
	BOOST_CHECK_EQUAL(r[2], 1000u);

	r.clear();
	idx.query(0, 999, 71, r);
	BOOST_CHECK(r.empty());
}

BOOST_AUTO_TEST_SUITE_END()
