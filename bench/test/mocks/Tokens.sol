// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {ERC1155} from "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";

/// Test-only tokens (OpenZeppelin 5.0.2, MIT).
contract PermitToken is ERC20Permit {
    constructor() ERC20("Permit Token", "PRM") ERC20Permit("Permit Token") {}
    function mint(address to, uint256 amt) external { _mint(to, amt); }
}

contract NFT721 is ERC721 {
    constructor() ERC721("NFT", "NFT") {}
    function safeMint(address to, uint256 id) external { _safeMint(to, id); }
}

contract Multi1155 is ERC1155 {
    constructor() ERC1155("") {}
    function mint(address to, uint256 id, uint256 amt) external { _mint(to, id, amt, ""); }
    function mintBatch(address to, uint256[] calldata ids, uint256[] calldata amts) external { _mintBatch(to, ids, amts, ""); }
}

/// A "verifier" that accepts everything: used to show that a CHANGED verifier code is rejected (M-1).
contract AcceptAllVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x024ad318;
    }
}
