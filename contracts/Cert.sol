// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC721/extensions/ERC721URIStorage.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

contract AnimusSoulboundCert is ERC721URIStorage, Ownable {
    uint256 private _nextTokenId = 1;

    event CredentialMinted(
        uint256 indexed tokenId,
        address indexed studentWallet,
        string tokenURI
    );

    constructor() ERC721("Animus Digital Degree", "ANIMUS") Ownable(msg.sender) {}

    function mintCert(address studentWallet, string memory uri)
        external
        onlyOwner
        returns (uint256)
    {
        uint256 tokenId = _nextTokenId++;
        _safeMint(studentWallet, tokenId);
        _setTokenURI(tokenId, uri);
        emit CredentialMinted(tokenId, studentWallet, uri);
        return tokenId;
    }

    // Soulbound lock: blocks peer-to-peer transfers while allowing mint (from == 0) and burn (to == 0)
    function _update(address to, uint256 tokenId, address auth)
        internal
        override
        returns (address)
    {
        address from = _ownerOf(tokenId);
        if (from != address(0) && to != address(0)) {
            revert("Soulbound: Degrees cannot be transferred.");
        }
        return super._update(to, tokenId, auth);
    }
}